//--------------------------------------------------------------------------
// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.
//
// This program is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License Version 2 as published
// by the Free Software Foundation.  You may not use, modify or distribute
// this program under any other version of the GNU General Public License.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
//--------------------------------------------------------------------------
// http_msg_head_shared.cc author Tom Peters <thopeter@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "http_msg_head_shared.h"

#include <unordered_set>

#include "hash/hash_key_operations.h"

#include "http_cache_data.h"
#include "http_common.h"
#include "http_context_data.h"
#include "http_enum.h"
#include "http_module.h"
#include "http_msg_request.h"

using namespace HttpCommon;
using namespace HttpEnums;
using namespace snort;

HttpMsgHeadShared::HttpMsgHeadShared(const uint8_t* buffer, const uint16_t buf_size, HttpFlowData* session_data_,
    SourceId source_id_, bool buf_owner, Flow* flow_,
    const HttpParaList* params_): HttpMsgSection(buffer, buf_size, session_data_, source_id_,
    buf_owner, flow_, params_), own_msg_buffer(buf_owner)
{ }

HttpMsgHeadShared::~HttpMsgHeadShared()
{
    delete[] header_line;
    delete[] header_name;
    delete[] header_name_id;
    delete[] header_value;
    NormalizedHeader* list_ptr = norm_heads;
    while (list_ptr != nullptr)
    {
        NormalizedHeader* temp_ptr = list_ptr;
        list_ptr = list_ptr->next;
        delete temp_ptr;
    }
}

int32_t HttpMsgHeadShared::get_content_type()
{
    if (content_type != STAT_NOT_COMPUTE)
        return content_type;

    const Field& content_type_hdr = get_header_value_norm(HEAD_CONTENT_TYPE);
    const uint8_t* start = content_type_hdr.start();
    int32_t len = content_type_hdr.length();

    if (len <= 0)
    {
        content_type = CT__OTHER;
        return content_type;
    }

    if (const uint8_t* semicolon = (const uint8_t*)memchr(start, ';', len))
        len = semicolon - start;

    content_type = str_to_code(start, len, content_type_list);
    return content_type;
}

// All the header processing that is done for every message (i.e. not just-in-time) is done here.
void HttpMsgHeadShared::analyze()
{
    parse_header_block();
    parse_header_lines();
    create_norm_head_list();

    // Header/trailer 298 is already transaction-scoped, so raise it from eval and log this section.
    if (source_id == SRC_CLIENT and transaction->has_pending_size_298())
    {
        session_data->events[source_id]->create_event_if_new(EVENT_REQUEST_SIZE_TOO_LONG);
        if (transaction->claim_size_298_count())
            HttpModule::increment_peg_counts(PEG_MAX_REQUEST_SIZE_EXCEEDED);
    }
}

void HttpMsgHeadShared::create_norm_head_list()
{
    // This function does not do the actual JIT normalization of header values. It converts the
    // header names into numeric IDs and creates a linked list of all the different headers that
    // are present in the message along with the number of times each one appears.
    const int32_t max_value_length = params->maximum_header_value_length;
    const auto hx_info = session_data->is_for_httpx() ?
        session_data->take_hx_header_info() : HXHeaderInfo{};
    const bool check_repeats = get_inspection_section() == PS_HEADER and
        !params->repeated_headers.empty();
    std::unordered_set<const std::string*> repeated_headers_seen;
    std::string lower_name;

    for (int j=0; j < num_headers; j++)
    {
        derive_header_name_id(j, lower_name);

        if (check_repeats and first_repeated_header_index < 0)
        {
            const auto it = params->repeated_headers.find(lower_name);
            if (it != params->repeated_headers.end() and
                (!repeated_headers_seen.insert(&*it).second or
                 (header_name_id[j] == HEAD_COOKIE and hx_info.cookie_fields_merged)))
            {
                first_repeated_header_index = j;
            }
        }

        if (max_value_length > 0 and get_inspection_section() == PS_HEADER and
            header_value[j].length() > max_value_length and
            header_name_id[j] != HEAD_COOKIE and header_name_id[j] != HEAD_SET_COOKIE)
        {
            const uint8_t* value = header_value[j].start();
            int32_t begin = 0;
            int32_t end = header_value[j].length();
            while (begin < end and is_sp_tab[value[begin]])
                begin++;
            while (end > begin and is_sp_tab[value[end - 1]])
                end--;

            // cppcheck-suppress knownConditionTrueFalse ; result depends on packet contents
            if (end - begin > max_value_length)
                raise_max_header_value_length(end - begin, header_line[j]);
        }

        if (header_name_id[j] > 0)
        {
            if (headers_present[header_name_id[j]])
            {
                NormalizedHeader* list_ptr;
                for (list_ptr = norm_heads; list_ptr->id != header_name_id[j];
                    list_ptr = list_ptr->next);
                list_ptr->count++;
            }
            else
            {
                headers_present[header_name_id[j]] = true;
                NormalizedHeader* tmp_ptr = norm_heads;
                norm_heads = new NormalizedHeader(tmp_ptr, 1, header_name_id[j]);
                track_mem(sizeof(NormalizedHeader));
            }
        }
    }
}

// Divide up the block of header fields into individual header field lines.
void HttpMsgHeadShared::parse_header_block()
{
    int32_t bytes_used = 0;
    num_headers = 0;
    max_header_line = 0;
    int32_t num_seps;
    int32_t unsafe_value_index = STAT_NOT_COMPUTE;

    // The number of header lines in a message may be zero
    const int32_t nlines = session_data->num_head_lines[source_id];
    const size_t line_count = nlines > 0 ? (size_t)nlines : 0u;
    header_line = new Field[line_count];
    track_mem(line_count * sizeof(Field));

    // session_data->num_head_lines is computed by HttpStreamSplitter without consideration of
    // wrapping and may occasionally overstate the actual number of headers. That was OK for
    // allocating space for the header_line array, but henceforth rely on num_headers which is
    // calculated correctly.
    while (bytes_used < msg_text.length())
    {
        bool unsafe_value = false;
        const int32_t header_length = find_next_header(msg_text.start() + bytes_used,
            msg_text.length() - bytes_used, num_seps, unsafe_value);
        if (header_length == 0)
            break;

        assert(num_headers < session_data->num_head_lines[source_id]);
        if (header_length >  max_header_line)
        {
            max_header_line = header_length;
        }
        header_line[num_headers].set(header_length, msg_text.start() + bytes_used + num_seps);
        if (header_line[num_headers].length() > params->maximum_header_length)
        {
            add_infraction(INF_TOO_LONG_HEADER);
            create_event(EVENT_LONG_HDR);
        }
        bytes_used += num_seps + header_line[num_headers].length();
        if (unsafe_value && unsafe_value_index == STAT_NOT_COMPUTE)
            unsafe_value_index = num_headers;
        ++num_headers;
    }
    if (num_headers > params->maximum_headers)
    {
        add_infraction(INF_TOO_MANY_HEADERS);
        create_event(EVENT_MAX_HEADERS);
        HttpModule::increment_peg_counts(PEG_HEADER_COUNT_EXCEEDED);
    }
    if (unsafe_value_index != STAT_NOT_COMPUTE)
        raise_unsafe_header(header_line[unsafe_value_index]);
}

struct HttpMsgHeadShared::HeaderLineScan
{
    explicit HeaderLineScan(HttpMsgHeadShared& section)
        : section(section), enabled(section.get_inspection_section() == PS_HEADER)
    { }

    void update(uint8_t octet)
    {
        if (!enabled)
            return;

        if (has_colon)
        {
            has_value = has_value or !is_sp_tab[octet];
            // Values allow HTAB and RFC 9110 obs-text. CR and LF never reach here.
            unsafe_value = unsafe_value or (octet < 0x20 and octet != '\t') or octet == 0x7f;
        }
        else if (octet == ':')
            has_colon = true;
        else
            has_name = has_name or !is_sp_tab[octet];
    }

    void finish(const uint8_t* line, int32_t line_length)
    {
        if (!enabled)
            return;

        const bool malformed = (multiline and !section.session_data->for_httpx) or !has_colon or
            !has_name or !has_value;
        if (!multiline and !malformed)
            return;

        const Field raw_line(line_length, line);

        if (multiline)
            section.raise_unsafe_header(raw_line);

        if (malformed)
            section.raise_malformed_header(raw_line);
    }

    HttpMsgHeadShared& section;
    const bool enabled;
    bool has_colon = false;
    bool multiline = false;
    bool has_name = false;
    bool has_value = false;
    bool unsafe_value = false;
};

// The header section produced by the splitter is of the form:
//
// [CRs]<header 1><separators><header 2><separators> ... <header N>
//
// where separators are CRs or LFs. The CRs at the beginning are a pathological case that will
// virtually never happen. There are no separators after the final header.
//
// This function splits out the next header from the header block. The return value is the length
// of the header without any separators. num_seps is the number of separators to skip over before
// the header starts.
//
// Wrapping is fully supported by http_inspect. Wrapping is deprecated by the RFC and some major
// browsers don't support it. Wrapped headers are very dangerous and should be regarded with
// extreme suspicion.
//
// Except for wrapping, header lines may end with CRLF (correct), LF (incorrect but widely
// tolerated), and CR without LF (very incorrect). The latter is widely supported but some major
// browsers don't support it*. Bare CR separators are very dangerous and should be regarded with
// extreme suspicion. The splitter detects them which is why there is no event generated here.
// Bare LFs are probably not a big deal.
//
// * Not necessarily the same ones that don't support wrapping.

// FIXIT-M Need to generate EVENT_EXCEEDS_SPACES for excessive white space within a header.

int32_t HttpMsgHeadShared::find_next_header(const uint8_t* buffer, int32_t length,
    int32_t& num_seps, bool& unsafe_value)
{
    int32_t pos = 0;
    // Splitter guarantees buffer will not end on CR or LF.
    for (; is_cr_lf[buffer[pos]]; pos++);
    num_seps = pos;

    HeaderLineScan scan(*this);

    for (; pos < length; pos++)
    {
        if (is_cr_lf[buffer[pos]])
        {
            // Check for wrapping
            if ((pos + 2 < length && buffer[pos] == '\r' && buffer[pos + 1] == '\n' &&
                    !is_sp_tab[buffer[pos + 2]]) ||
                (pos + 1 < length && buffer[pos] == '\n' &&
                    !is_sp_tab[buffer[pos + 1]]) ||
                (pos + 1 < length && buffer[pos] == '\r' &&
                    !is_sp_tab_lf[buffer[pos + 1]]))
            {
                break;
            }
            else
            {
                add_infraction(INF_HEADER_WRAPPING);
                create_event(EVENT_HEADER_WRAPPING);

                scan.multiline = true;
            }
        }
        else
            scan.update(buffer[pos]);
    }
    if (pos == length && session_data->partial_flush[source_id] &&
        session_data->num_excess[source_id] == 0)
        return 0;

    const int32_t len = pos - num_seps;

    scan.finish(buffer + num_seps, len);
    unsafe_value = scan.unsafe_value;

    return len;
}

// Divide header field lines into field name and field value
void HttpMsgHeadShared::parse_header_lines()
{
    const size_t nh = num_headers > 0 ? (size_t)num_headers : 0u;
    header_name = new Field[nh];
    header_value = new Field[nh];
    header_name_id = new HeaderId[nh];
    track_mem(nh * (2 * sizeof(Field) + sizeof(HeaderId)));

    for (int k=0; k < num_headers; k++)
    {
        int colon;
        for (colon=0; colon < header_line[k].length(); colon++)
        {
            if (header_line[k].start()[colon] == ':')
                break;
        }
        if (colon < header_line[k].length())
        {
            header_name[k].set(colon, header_line[k].start());
            header_value[k].set(header_line[k].length() - colon - 1,
                                header_line[k].start() + colon + 1);
        }
        else
        {
            add_infraction(INF_BAD_HEADER);
            create_event(EVENT_BAD_HEADER);
            header_name[k].set(STAT_PROBLEMATIC);
            header_value[k].set(STAT_PROBLEMATIC);
        }
    }
}

void HttpMsgHeadShared::derive_header_name_id(int index, std::string& lower_name)
{
    lower_name.clear();
    const int32_t length = header_name[index].length();
    const uint8_t* buffer = header_name[index].start();

    if (length <= 0)
    {
        header_name_id[index] = HEAD__PROBLEMATIC;
        return;
    }

    // Normalize header field name to lower case and remove LWS for matching purposes
    bool unsafe_name = false;
    for (int32_t k=0; k < length; k++)
    {
        if (!is_sp_tab_cr_lf[buffer[k]])
        {
            lower_name += ((buffer[k] < 'A') || (buffer[k] > 'Z')) ?
                buffer[k] : buffer[k] - ('A' - 'a');
            if (!is_print_char[buffer[k]])
            {
                add_infraction(INF_BAD_CHAR_IN_HEADER_NAME);
                create_event(EVENT_BAD_CHAR_IN_HEADER_NAME);
            }
        }
        else
        {
            add_infraction(INF_HEAD_NAME_WHITESPACE);
            create_event(EVENT_HEAD_NAME_WHITESPACE);
        }

        if (!token_char[buffer[k]])
            unsafe_name = true;
    }
    header_name_id[index] = (HeaderId)str_to_code(
        reinterpret_cast<const uint8_t*>(lower_name.data()),
        static_cast<int32_t>(lower_name.length()), params->header_list);

    if (unsafe_name)
        raise_unsafe_header(header_line[index]);
}

void HttpMsgHeadShared::raise_unsafe_header(const Field& raw_header)
{
    if (get_inspection_section() != PS_HEADER)
        return;

    if (session_data->partial_flush[source_id])
        return;

    HttpTmpBufferCache& tmp_cache = HttpContextData::get_tmp_buffers();

    if (tmp_cache.unsafe_header.length() != STAT_NOT_COMPUTE)
        return;

    HttpModule::increment_peg_counts(PEG_UNSAFE_HEADER_CHAR);

    // Every caller passes a parsed header line, so the stash always arms the check above.
    assert(raw_header.length() > 0);
    tmp_cache.unsafe_header.set(raw_header.length(), raw_header.start());

    create_event(EVENT_UNSAFE_CHARACTERS_IN_HEADER);
}

NormalizedHeader* HttpMsgHeadShared::get_header_node(HeaderId header_id) const
{
    if (!headers_present[header_id])
        return nullptr;

    NormalizedHeader* list_ptr;
    for (list_ptr = norm_heads; list_ptr->id != header_id; list_ptr = list_ptr->next);
    return (list_ptr);
}

int HttpMsgHeadShared::get_header_count(HeaderId header_id) const
{
    const NormalizedHeader* node = get_header_node(header_id);
    return (node != nullptr) ? node->count : 0;
}

const Field& HttpMsgHeadShared::get_classic_raw_header()
{
    if (classic_raw_header.length() != STAT_NOT_COMPUTE)
        return classic_raw_header;
    const HeaderId cookie_head = (source_id == SRC_CLIENT) ? HEAD_COOKIE : HEAD_SET_COOKIE;
    if (!headers_present[cookie_head])
    {
        // There are no cookies so the classic headers are the whole thing
        classic_raw_header.set(msg_text);
        return classic_raw_header;
    }

    // Figure out how much space to allocate by stepping through the headers in advance
    int32_t length = 0;
    for (int k = 0; k < num_headers; k++)
    {
        if (header_name_id[k] == cookie_head)
            continue;
        // All header line Fields point into the buffer holding the entire message section.
        // Calculation must account for separators between header lines, but there are none
        // following the final header line.
        const int32_t head_len = (k == num_headers-1) ? header_line[k].length() :
            header_line[k+1].start() - header_line[k].start();
        length += head_len;
    }

    // Step through headers again and do the copying this time
    uint8_t* const buffer = new uint8_t[length];
    int32_t current = 0;
    for (int k = 0; k < num_headers; k++)
    {
        if (header_name_id[k] == cookie_head)
            continue;
        const int32_t head_len = (k == num_headers-1) ? header_line[k].length() :
            header_line[k+1].start() - header_line[k].start();
        memcpy(buffer + current, header_line[k].start(), head_len);
        current += head_len;
    }
    assert(current == length);

    classic_raw_header.set(length, buffer, true);
    track_mem(length);
    return classic_raw_header;
}

const Field& HttpMsgHeadShared::get_classic_norm_header()
{
    return classic_normalize(get_classic_raw_header(), classic_norm_header,
        false, params->uri_param);
}

const Field& HttpMsgHeadShared::get_classic_raw_cookie()
{
    HeaderId cookie_head = (source_id == SRC_CLIENT) ? HEAD_COOKIE : HEAD_SET_COOKIE;
    return get_header_value_norm(cookie_head);
}

const Field& HttpMsgHeadShared::get_classic_norm_cookie()
{
    return classic_normalize(get_classic_raw_cookie(), classic_norm_cookie,
        false, params->uri_param);
}

const Field& HttpMsgHeadShared::get_header_value_raw(HeaderId header_id) const
{
    // If the same header field appears more than once the first one will be returned.
    if (!headers_present[header_id])
        return Field::FIELD_NULL;
    for (int k=0; k < num_headers; k++)
    {
        if (header_name_id[k] == header_id)
        {
            return header_value[k];
        }
    }
    assert(false);
    return Field::FIELD_NULL;
}

// Get raw header values. If the same header field appears more than once the
// values are converted into a comma-separated list
const Field& HttpMsgHeadShared::get_all_header_values_raw(HeaderId header_id)
{
    NormalizedHeader* node = get_header_node(header_id);
    if (node == nullptr)
        return Field::FIELD_NULL;

    return node->get_comma_separated_raw(*this, transaction->get_infractions(source_id),
        session_data->events[source_id], header_name_id, header_value, num_headers);
}

const Field& HttpMsgHeadShared::get_header_value_norm(HeaderId header_id)
{
    NormalizedHeader* node = get_header_node(header_id);
    if (node == nullptr)
        return Field::FIELD_NULL;

    return node->get_norm(transaction->get_infractions(source_id),
        session_data->events[source_id], header_name_id, header_value, num_headers);
}

// For downloads we use the hash of the URL if it exists. For uploads we use a hash of the filename
// parameter in the Content-Disposition header, if one exists. Otherwise the file_index is 0,
// meaning the file verdict will not be cached.
uint64_t HttpMsgHeadShared::get_file_cache_index()
{
    if (file_cache_index_computed)
        return file_cache_index;

    if (source_id == SRC_SERVER)
    {
        if ((request != nullptr) and (request->get_http_uri() != nullptr))
        {
            const Field& abs_path = request->get_http_uri()->get_abs_path();
            if (abs_path.length() > 0)
            {
                file_cache_index = str_to_hash(abs_path.start(), abs_path.length());
            }
        }
    }
    else
    {
        const Field& cd_filename = get_content_disposition_filename();
        if (cd_filename.length() > 0)
            file_cache_index = str_to_hash(cd_filename.start(), cd_filename.length());
    }
    file_cache_index_computed = true;

    return file_cache_index;
}

const Field& HttpMsgHeadShared::get_content_disposition_filename()
{
    if (content_disposition_filename.length() == STAT_NOT_COMPUTE)
        extract_filename_from_content_disposition();

    return content_disposition_filename;
}

void HttpMsgHeadShared::raise_malformed_header(const Field& malformed_line)
{
    HttpTmpBufferCache& tmp_cache = HttpContextData::get_tmp_buffers();

    if (tmp_cache.malformed_header.length() != STAT_NOT_COMPUTE)
        return;

    HttpModule::increment_peg_counts(PEG_MALFORMED_HEADERS);

    assert(malformed_line.length() > 0);
    tmp_cache.malformed_header.set(malformed_line);

    create_event(EVENT_MALFORMED_HEADER);
}

void HttpMsgHeadShared::raise_max_header_value_length(int32_t value_length,
    const Field& long_line)
{
    constexpr auto slot_index = get_tmp_buffer_index<DETAIL_119_302>();

    auto& tmp_cache = HttpContextData::get_tmp_buffers();
    auto& slot_ptr = tmp_cache.tmp_bufs[slot_index];

    if (!slot_ptr)
        slot_ptr = std::make_unique<HttpTmpBuffer>();

    auto& slot = *slot_ptr;

    if (slot.num != 0)
        return;

    slot.num = value_length;
    slot.text.clear();
    slot.field.reset();
    tmp_cache.long_value_header.set(long_line);

    HttpModule::increment_peg_counts(PEG_MAX_HEADER_VALUE_EXCEEDED);

    create_event(EVENT_MAX_HEADER_VALUE_LENGTH);
}

const Field& HttpMsgHeadShared::get_first_repeated_header_name() const
{
    if (first_repeated_header_index >= 0)
        return header_name[first_repeated_header_index];

    return Field::FIELD_NULL;
}

#if defined(REG_TEST) || defined(UNIT_TEST)
#define CD_RESET_VISITS() cd_scan_visits = 0
#define CD_COUNT_VISITS(n) cd_scan_visits += (n)
#else
#define CD_RESET_VISITS() do { } while (false)
#define CD_COUNT_VISITS(n) do { } while (false)
#endif

// Extract the filename from the content-disposition header
void HttpMsgHeadShared::extract_filename_from_content_disposition()
{
    CD_RESET_VISITS();

    const Field& cont_disp = get_header_value_raw(HEAD_CONTENT_DISPOSITION);

    const uint8_t* cur = cont_disp.start();
    const uint8_t* const end = cont_disp.start() + cont_disp.length();
    const uint8_t* fname_begin = nullptr;
    const uint8_t* fname_end = nullptr;
    bool char_set = false;
    enum {
        CD_STATE_START,
        CD_STATE_SKIP_QUOTED,
        CD_STATE_BEFORE_VAL,
        CD_STATE_VAL,
        CD_STATE_QUOTED_VAL,
        CD_STATE_BEFORE_EXT_VAL,
        CD_STATE_CHARSET,
        CD_STATE_LANGUAGE,
        CD_STATE_EXT_VAL,
        CD_STATE_FINAL,
        CD_STATE_PROBLEM
    };
    const char *cd_file1 = "filename";
    const char *cd_file2 = "filename*";
    const uint8_t* regular_fname_begin = nullptr;
    const uint8_t* regular_fname_end = nullptr;
    bool extended_filename = false;

    if (cont_disp.length() <= 0)
    {
        content_disposition_filename.set(STAT_NOT_PRESENT);
        return;
    }
    uint8_t state = CD_STATE_START;

    while (cur < end and state != CD_STATE_PROBLEM)
    {
        CD_COUNT_VISITS(1);
        switch (state)
        {
            case CD_STATE_START:
                if (*cur == '"')
                {
                    state = CD_STATE_SKIP_QUOTED;
                    break;
                }
                if (*cur != 'f' && *cur != 'F')
                    break;
                if (cur > cont_disp.start())
                {
                    const uint8_t prev = *(cur - 1);
                    if (prev != ';' && prev != ',' && prev != ' ' && prev != '\t' &&
                        prev != '\r' && prev != '\n')
                        break;
                }

                CD_COUNT_VISITS(strlen(cd_file2) + strlen(cd_file1) + 2);
                if (static_cast<size_t>(end - cur) >= strlen(cd_file2) &&
                    !strncasecmp((const char*)cur, cd_file2, strlen(cd_file2)))
                {
                    const uint8_t* const after_name = cur + strlen(cd_file2);
                    if (after_name == end || *after_name == '=' || *after_name == ' ' ||
                        *after_name == '\t')
                    {
                        extended_filename = true;
                        state = CD_STATE_BEFORE_EXT_VAL;
                        cur = after_name - 1;
                        break;
                    }
                }

                if (static_cast<size_t>(end - cur) >= strlen(cd_file1) &&
                    !strncasecmp((const char*)cur, cd_file1, strlen(cd_file1)))
                {
                    const uint8_t* const after_name = cur + strlen(cd_file1);
                    if (after_name == end || *after_name == '=' || *after_name == ' ' ||
                        *after_name == '\t')
                    {
                        extended_filename = false;
                        state = CD_STATE_BEFORE_VAL;
                        cur = after_name - 1;
                        break;
                    }
                }

                break;
            case CD_STATE_SKIP_QUOTED:
                if (*cur == '\\' && cur + 1 < end)
                    cur++;
                else if (*cur == '"')
                    state = CD_STATE_START;
                break;
            case CD_STATE_BEFORE_VAL:
                if (*cur == '=')
                    state = CD_STATE_VAL;
                else if (*cur != ' ' && *cur != '\t')
                    state = CD_STATE_PROBLEM;
                break;
            case CD_STATE_VAL:
                if (!fname_begin && *cur == '"')
                    state = CD_STATE_QUOTED_VAL;
                else if (*cur == ';' || *cur == '\r' || *cur == '\n' || *cur == ' ' || *cur == '\t')
                {
                    if (fname_begin)
                    {
                        fname_end = cur;
                        state =  CD_STATE_FINAL;
                    }
                }
                else if (!fname_begin)
                    fname_begin = cur;
                break;
            case CD_STATE_QUOTED_VAL:
                if (!fname_begin)
                    fname_begin = cur;
                if (*cur == '"' )
                {
                    fname_end = cur;
                    state =  CD_STATE_FINAL;
                }
                break;
            case CD_STATE_BEFORE_EXT_VAL:
                if (*cur == '=')
                    state = CD_STATE_CHARSET;
                else if (*cur != ' ' && *cur != '\t')
                    state = CD_STATE_PROBLEM;
                break;
            case CD_STATE_CHARSET:
                if (*cur == '\'')
                {
                    if (!char_set)
                    {
                        state = CD_STATE_PROBLEM;
                        break;
                    }
                    else
                        state = CD_STATE_LANGUAGE;
                }
                else if (!char_set)
                {
                    // Ignore space before the ext-value
                    while (cur < end && *cur == ' ')
                        cur++;
                    if (cur < end)
                    {
                        if (!strncasecmp((const char*) cur, "UTF-8", 5))
                            cur += 5;
                        else if (!strncasecmp((const char*) cur, "ISO-8859-1", 10))
                            cur += 10;
                        else if (!strncasecmp((const char*) cur, "mime-charset", 12))
                            cur += 12;
                        else
                        {
                            state = CD_STATE_PROBLEM;
                            break;
                        }
                        char_set = true;
                        continue;
                    }
                }
                else
                {
                    state = CD_STATE_PROBLEM;
                    break;
                }
                break;
            case CD_STATE_LANGUAGE:
                if (*cur == '\'')
                    state = CD_STATE_EXT_VAL;
                break;
            case CD_STATE_EXT_VAL:
                if(*cur == ';' || *cur == '\r' || *cur == '\n' || *cur == ' ' || *cur == '\t')
                {
                    fname_end = cur;
                    state = CD_STATE_FINAL;
                }
                else if (!fname_begin)
                    fname_begin = cur;
                break;
            case CD_STATE_FINAL:
                if (fname_begin && fname_end)
                {
                    // filename* has precedence over filename and ends the search
                    if (extended_filename)
                    {
                        content_disposition_filename.set(fname_end-fname_begin, fname_begin);
                        return;
                    }

                    // Keep the first regular filename as a fallback while scanning for
                    // a later filename*, which would take precedence over it
                    if (!regular_fname_begin)
                    {
                        regular_fname_begin = fname_begin;
                        regular_fname_end = fname_end;
                    }
                    fname_begin = fname_end = nullptr;
                    state = CD_STATE_START;
                    continue;
                }
                // fallthrough
            default:
                state = CD_STATE_PROBLEM;
                break;
        }
        cur++;
    }
    switch (state)
    {
        case CD_STATE_START:
        case CD_STATE_SKIP_QUOTED:
            // The header ended without a filename parameter. Parameter names that
            // merely contain "filename" are valid, so this is not a malformed value.
            if (regular_fname_begin)
                content_disposition_filename.set(regular_fname_end-regular_fname_begin,
                    regular_fname_begin);
            else
                content_disposition_filename.set(STAT_NOT_PRESENT);
            break;
        case CD_STATE_FINAL:
        case CD_STATE_VAL:
        case CD_STATE_EXT_VAL:
            if (fname_begin)
            {
                if (!fname_end)
                    fname_end = end;
                if (extended_filename || !regular_fname_begin)
                    content_disposition_filename.set(fname_end-fname_begin, fname_begin);
                else
                    content_disposition_filename.set(regular_fname_end-regular_fname_begin,
                        regular_fname_begin);
                break;
            }
            // fallthrough
        default:
            add_infraction(INF_MALFORMED_CD_FILENAME);
            create_event(EVENT_MALFORMED_CD_FILENAME);
            content_disposition_filename.set(STAT_PROBLEMATIC);
            break;
    }
}

#undef CD_RESET_VISITS
#undef CD_COUNT_VISITS

#ifdef REG_TEST
void HttpMsgHeadShared::print_headers(FILE* output)
{
    char title_buf[100];
    if (num_headers != STAT_NO_SOURCE)
        fprintf(output, "Number of headers: %d\n", num_headers);
    for (int j=0; j < num_headers; j++)
    {
        snprintf(title_buf, sizeof(title_buf), "Header ID %d", header_name_id[j]);
        header_value[j].print(output, title_buf);
    }
    for (int k=1; k <= HEAD__MAX_VALUE-1; k++)
    {
        if (get_header_value_norm((HeaderId)k).length() != STAT_NO_SOURCE)
        {
            snprintf(title_buf, sizeof(title_buf), "Normalized header %d", k);
            get_header_value_norm((HeaderId)k).print(output, title_buf);
        }
    }
}
#endif
