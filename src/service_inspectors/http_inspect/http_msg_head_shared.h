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
// http_msg_head_shared.h author Tom Peters <thopeter@cisco.com>

#ifndef HTTP_MSG_HEAD_SHARED_H
#define HTTP_MSG_HEAD_SHARED_H

#include <bitset>
#include <string>

#include "http_common.h"
#include "http_enum.h"
#include "http_field.h"
#include "http_msg_section.h"
#include "http_normalized_header.h"
#include "http_str_to_code.h"

//-------------------------------------------------------------------------
// HttpMsgHeadShared class
//-------------------------------------------------------------------------

class HttpMsgHeadShared : public HttpMsgSection
{
public:
    void analyze() override;

    const Field& get_classic_raw_cookie();
    const Field& get_classic_norm_header();
    const Field& get_classic_norm_cookie();
    const Field& get_header_value_raw(HttpEnums::HeaderId header_id) const;
    const Field& get_all_header_values_raw(HttpEnums::HeaderId header_id);
    const Field& get_header_value_norm(HttpEnums::HeaderId header_id);
    const Field& get_first_repeated_header_name() const override;
    int get_header_count(HttpEnums::HeaderId header_id) const;
    uint32_t get_length() const override
    // +4 to account for \r\n\r\n at the end of the section that was removed by the splitter
    { auto len = HttpMsgSection::get_length(); return (len > 0) ? len + 4 : 0; }

    // Tables of header field names and header value names
    static const StrCode header_list[];
    static const StrCode content_code_list[];
    static const StrCode content_type_list[];
    static const StrCode charset_code_list[];
    static const StrCode charset_code_opt_list[];
    static const StrCode transfer_encoding_list[];
    static const StrCode upgrade_list[];

    // The file_cache_index is used along with the source ip and destination ip to cache file
    // verdicts.
    uint64_t get_file_cache_index();
    const Field& get_content_disposition_filename();
    int32_t get_num_headers() const { return num_headers; }
    int32_t get_max_header_line() const { return max_header_line; }
    int32_t get_content_type();

protected:
    HttpMsgHeadShared(const uint8_t* buffer, const uint16_t buf_size,
        HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner, snort::Flow* flow_,
        const HttpParaList* params_);
    ~HttpMsgHeadShared() override;
    // Get the next item in a comma-separated header value and convert it to an enum value
    static int32_t get_next_code(const Field& field, int32_t& offset, const StrCode table[]);
    // Do a case insensitive search for "boundary=" in a Field
    static bool boundary_present(const Field& field);

    // A '*' matches one or more token characters, so never a '/', ',', space, CR or LF
    static bool content_type_matches(const std::string& pattern, const uint8_t* value,
        int32_t len);

    // These take the raw value; normalizing strips the quotes and token characters they check

    // Length of the media type, with offset set to where it begins
    static int32_t content_type_media_type(const uint8_t* value, int32_t len, int32_t& offset);

    // True when this is not one media type: a comma outside a quoted string, or open quoting
    static bool content_type_is_list(const uint8_t* value, int32_t len);

    // All of these are indexed by the relative position of the header field in the message

    Field* header_line = nullptr;
    Field* header_value = nullptr;
    HttpEnums::HeaderId* header_name_id = nullptr;
    int32_t num_headers = HttpCommon::STAT_NOT_COMPUTE;
    int32_t max_header_line = HttpCommon::STAT_NOT_COMPUTE;

#ifdef REG_TEST
    void print_headers(FILE* output);
#endif

#ifdef UNIT_TEST
    friend class HttpMsgHeadSharedTestPeer;
#endif

private:
    struct HeaderLineScan;

    static const int MAX = HttpEnums::HEAD__MAX_VALUE + HttpEnums::MAX_CUSTOM_HEADERS;

    void parse_header_block();
    int32_t find_next_header(const uint8_t* buffer, int32_t length, int32_t& num_seps,
        bool& unsafe_value);
    void parse_header_lines();
    void create_norm_head_list();
    void derive_header_name_id(int index, std::string& lower_name);
    const Field& get_classic_raw_header();

    void raise_malformed_header(const Field& malformed_line);

    void raise_max_header_value_length(int32_t value_length, const Field& long_line);

    void raise_unsafe_header(const Field& raw_header);

    Field classic_raw_header;    // raw headers with cookies spliced out
    Field classic_norm_header;   // URI normalization applied
    Field classic_norm_cookie;   // URI normalization applied to concatenated cookie values
    Field* header_name = nullptr;

    NormalizedHeader* get_header_node(HttpEnums::HeaderId k) const;
    NormalizedHeader* norm_heads = nullptr;

    std::bitset<MAX> headers_present = 0;
    // Index into header_name for the first repeated configured header in this section.
    int32_t first_repeated_header_index = HttpCommon::STAT_NOT_PRESENT;

    void extract_filename_from_content_disposition();
    Field content_disposition_filename;
#if defined(REG_TEST) || defined(UNIT_TEST)
    uint64_t cd_scan_visits = 0;
#endif
    uint64_t file_cache_index = 0;
    bool file_cache_index_computed = false;

    bool own_msg_buffer;
    int32_t content_type = HttpCommon::STAT_NOT_COMPUTE;
};

#endif

