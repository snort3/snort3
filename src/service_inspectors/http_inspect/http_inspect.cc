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
// http_inspect.cc author Tom Peters <thopeter@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "http_inspect.h"

#include <cassert>
#include <iomanip>
#include <sstream>

#include "detection/detection_engine.h"
#include "flow/stream_flow.h"
#include "flow/flow.h"
#include "framework/data_bus.h"
#include "log/unified2.h"
#include "protocols/packet.h"
#include "pub_sub/http_event_ids.h"
#include "pub_sub/http_inspection_event.h"
#include "stream/stream.h"

#include "http_common.h"
#include "http_context_data.h"
#include "http_cutter.h"
#include "http_enum.h"
#include "http_field_buffer.h"
#include "http_flow_data.h"
#include "http_js_norm.h"
#include "http_module.h"
#include "http_msg_body.h"
#include "http_msg_body_chunk.h"
#include "http_msg_body_cl.h"
#include "http_msg_body_hx.h"
#include "http_msg_body_old.h"
#include "http_msg_header.h"
#include "http_msg_request.h"
#include "http_msg_status.h"
#include "http_msg_trailer.h"
#include "http_param.h"
#include "http_stream_splitter.h"
#include "http_test_manager.h"

using namespace snort;
using namespace HttpCommon;
using namespace HttpEnums;

static std::string GetUnreservedChars(const ByteBitSet& bitset)
{
    const ByteBitSet& def_bitset(HttpParaList::UriParam::UriParam::default_unreserved_char);
    std::string chars;

    for (unsigned char c = 1; c; ++c)
        if (def_bitset[c] && !bitset[c])
            chars += c;

    return chars;
}

static std::string GetBadChars(const ByteBitSet& bitset)
{
    std::stringstream ss;
    ss << std::hex;

    for (unsigned i = 0; i < bitset.size(); ++i)
        if (bitset[i])
            ss << " 0x" << std::setw(2) << std::setfill('0') << i;

    auto str = ss.str();
    if ( !str.empty() )
        str.erase(0, 1);

    return str;
}


static std::string GetXFFHeaders(const StrCode *header_list)
{
    std::string hdr_list;
    for (int idx = 0; header_list[idx].code; idx++)
    {
        hdr_list += header_list[idx].name;
        hdr_list += " ";
    }

    // Remove the trailing whitespace, if any
    if (hdr_list.length())
    {
        hdr_list.pop_back();
    }
    return hdr_list;
}

static std::string GetRepeatedHeaders(
    const std::set<std::string, std::less<>>& headers)
{
    std::string result;

    for (const auto& header : headers)
    {
        if (!result.empty())
            result += ' ';
        result += header;
    }

    return result;
}

HttpInspect::HttpInspect(const HttpParaList* params_) :
    params(params_),
    xtra_trueip_id(Stream::reg_xtra_data_cb(get_xtra_trueip)),
    xtra_uri_id(Stream::reg_xtra_data_cb(get_xtra_uri)),
    xtra_host_id(Stream::reg_xtra_data_cb(get_xtra_host)),
    xtra_jsnorm_id(Stream::reg_xtra_data_cb(get_xtra_jsnorm))
{
#ifdef REG_TEST
    if (params->test_input)
    {
        HttpTestManager::activate_test_input(HttpTestManager::IN_HTTP);
    }
    if (params->test_output)
    {
        HttpTestManager::activate_test_output(HttpTestManager::IN_HTTP);
    }

    HttpTestManager::set_print_amount(params->print_amount);
    HttpTestManager::set_print_hex(params->print_hex);
    HttpTestManager::set_show_pegs(params->show_pegs);
    HttpTestManager::set_show_scan(params->show_scan);

#endif

    if (params->script_detection)
    {
        script_finder = new ScriptFinder(params->script_detection_handle);
    }
}

HttpInspect::~HttpInspect()
{
    delete params->mime_decode_conf;
    delete params;
    delete script_finder;
}

bool HttpInspect::configure(SnortConfig* sc)
{
    params->js_norm_param.configure();
    params->mime_decode_conf->sync_all_depths(sc);

    if (!pub_id)
        pub_id = DataBus::get_id(http_pub_key);

    return true;
}

void HttpInspect::create_event(unsigned pub_id, Flow* flow, const HttpFlowData& session,
    SourceId source_id, int sid)
{
    // Built-in suppression must not suppress the notification path.
    session.events[source_id]->create_event(sid);
    notify_inspection_issue(pub_id, flow, sid);
}

void HttpInspect::publish_inspection_outcome(
    unsigned pub_id, Flow* flow, uint32_t gid, uint32_t sid)
{
    if (!sid || !flow || !DataBus::valid(pub_id) ||
        !flow->inspector_event_notifications_requested())
        return;

    HttpInspectionEvent event(gid, sid);

    DataBus::publish(
        pub_id, HttpEventIds::INSPECTION_OUTCOME, event, flow);

    HttpModule::increment_peg_counts(PEG_INSPECTION_OUTCOME);
}

void HttpInspect::notify_inspection_issue(unsigned pub_id, Flow* flow, int sid)
{
    switch (sid)
    {
    case EVENT_SIMPLE_REQUEST:
    case EVENT_HEADERS_TOO_LONG:
    case EVENT_BAD_REQ_LINE:
    case EVENT_TOO_MUCH_LEADING_WS:
    case EVENT_PARTIAL_START:
    case EVENT_REQ_TOO_LONG:
    case EVENT_UNEXPECTED_H2_PREFACE:
        break;

    default:
        // Includes EVENT_LOSS_OF_SYNC: diagnostics only.
        return;
    }

    publish_inspection_outcome(pub_id, flow, HttpEnums::HTTP_GID, static_cast<uint32_t>(sid));
}

void HttpInspect::show(const SnortConfig*) const
{
    assert(params);

    auto unreserved_chars = GetUnreservedChars(params->uri_param.unreserved_char);
    auto bad_chars = GetBadChars(params->uri_param.bad_characters);
    auto denied_metacharacters = GetBadChars(params->denied_metacharacters);
    auto xff_headers = GetXFFHeaders(params->xff_headers);
    auto repeated_headers = GetRepeatedHeaders(params->repeated_headers);

    ConfigLogger::log_limit("request_depth", params->request_depth, -1);
    ConfigLogger::log_limit("response_depth", params->response_depth, -1);
    ConfigLogger::log_limit("partial_depth_header", params->partial_depth_header, -1, 0);
    ConfigLogger::log_limit("partial_depth_body", params->partial_depth_body, -1, 0);
    ConfigLogger::log_flag("unzip", params->unzip);
    ConfigLogger::log_flag("normalize_utf", params->normalize_utf);
    ConfigLogger::log_flag("decompress_pdf", params->decompress_pdf);
    ConfigLogger::log_flag("decompress_swf", params->decompress_swf);
    ConfigLogger::log_flag("decompress_zip", params->decompress_zip);
    ConfigLogger::log_flag("decompress_vba", params->decompress_vba);
    ConfigLogger::log_value("max_mime_attach", params->max_mime_attach);
    ConfigLogger::log_flag("script_detection", params->script_detection);
    ConfigLogger::log_flag("normalize_javascript", params->js_norm_param.normalize_javascript);
    ConfigLogger::log_value("max_javascript_whitespaces",
        params->js_norm_param.max_javascript_whitespaces);
    ConfigLogger::log_value("bad_characters", bad_chars.c_str());
    ConfigLogger::log_value("denied_metacharacters", denied_metacharacters.c_str());
    ConfigLogger::log_value("ignore_unreserved", unreserved_chars.c_str());
    ConfigLogger::log_flag("percent_u", params->uri_param.percent_u);
    ConfigLogger::log_flag("utf8", params->uri_param.utf8);
    ConfigLogger::log_flag("utf8_bare_byte", params->uri_param.utf8_bare_byte);
    ConfigLogger::log_flag("iis_unicode", params->uri_param.iis_unicode);
    ConfigLogger::log_value("iis_unicode_map_file", params->uri_param.iis_unicode_map_file.c_str());
    ConfigLogger::log_value("iis_unicode_code_page", params->uri_param.iis_unicode_code_page);
    ConfigLogger::log_flag("iis_double_decode", params->uri_param.iis_double_decode);
    ConfigLogger::log_value("oversize_dir_length", params->uri_param.oversize_dir_length);
    ConfigLogger::log_flag("backslash_to_slash", params->uri_param.backslash_to_slash);
    ConfigLogger::log_flag("plus_to_space", params->uri_param.plus_to_space);
    ConfigLogger::log_flag("simplify_path", params->uri_param.simplify_path);
    ConfigLogger::log_value("xff_headers", xff_headers.c_str());
    ConfigLogger::log_value("repeated_headers", repeated_headers.c_str());
    ConfigLogger::log_flag("request_body_app_detection", params->publish_request_body);
    ConfigLogger::log_limit("max_expansion_ratio",
        params->decompression_param.max_expansion_ratio, -1);
#ifdef HAVE_BROTLI
    ConfigLogger::log_flag("decompress_brotli", params->decompression_param.decompress_brotli);
    ConfigLogger::log_limit("max_brotli_decompressors",
        params->decompression_param.max_brotli_decompressors, 0u);
#endif
    ConfigLogger::log_limit("max_request_size", params->max_request_size, -1, 0);
    ConfigLogger::log_limit("max_request_line_length", params->max_request_line_length, -1, 0);
    ConfigLogger::log_limit("maximum_header_value_length",
        params->maximum_header_value_length, -1, 0);
    ConfigLogger::log_limit("max_request_body_size", params->max_request_body_size, -1, 0);

    if (!params->allowed_methods.empty())
    {
        std::string methods;
        for (const auto& m : params->allowed_methods)
            methods += (methods.empty() ? "" : " ") + m;
        ConfigLogger::log_value("allowed_methods", methods.c_str());
    }

    if (!params->disallowed_methods.empty())
    {
        std::string methods;
        for (const auto& m : params->disallowed_methods)
            methods += (methods.empty() ? "" : " ") + m;
        ConfigLogger::log_value("disallowed_methods", methods.c_str());
    }

    if (!params->allowed_content_type.empty())
    {
        std::string types;
        for (const auto& t : params->allowed_content_type)
            types += (types.empty() ? "" : " ") + t;
        ConfigLogger::log_value("allowed_content_type", types.c_str());
    }
}

PduSection HttpInspect::get_latest_is(const Packet* p)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return PS_NONE;

    // FIXIT-L revisit why we need this check. We should not be getting a current section back
    // for a raw packet but one of the test cases did exactly that.
    if (!(p->packet_flags & PKT_PSEUDO))
        return PS_NONE;

    return current_section->get_inspection_section();
}

SourceId HttpInspect::get_latest_src(const Packet* p)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return SRC__NOT_COMPUTE;

    return current_section->get_source_id();
}

bool HttpInspect::get_buf(InspectionBuffer::Type ibt, Packet* p, InspectionBuffer& b)
{
    switch (ibt)
    {
    case InspectionBuffer::IBT_KEY:
        return get_buf(HTTP_BUFFER_URI, p, b);

    case InspectionBuffer::IBT_HEADER:
        if (get_latest_is(p) == PS_TRAILER)
            return get_buf(HTTP_BUFFER_TRAILER, p, b);
        else
            return get_buf(HTTP_BUFFER_HEADER, p , b);

    case InspectionBuffer::IBT_BODY:
        return get_buf(HTTP_BUFFER_CLIENT_BODY, p, b);

    case InspectionBuffer::IBT_VBA:
        return get_buf(BUFFER_VBA_DATA, p, b);

    case InspectionBuffer::IBT_JS_DATA:
        return get_buf(BUFFER_JS_DATA, p, b);

    default:
        assert(false);
        return false;
    }
}

bool HttpInspect::get_buf(unsigned id, Packet* p, InspectionBuffer& b)
{
    HttpBufferInfo buffer_info(id);

    const Field& http_buffer = http_get_buf(p, buffer_info);

    if (http_buffer.length() <= 0)
        return false;

    b.data = http_buffer.start();
    b.len = http_buffer.length();
    b.is_accumulated = http_buffer.is_accumulated();

    return true;
}

const Field& HttpInspect::http_get_buf(const Packet* p, const HttpBufferInfo& buffer_info) const
{
    // Cheap path first: a current_section always means no splitter snapshot exists for this context
    HttpMsgSection* const current_section = HttpContextData::get_snapshot(p->flow, p->context);
    if (current_section != nullptr)
    {
        assert(([&]()
        {
            const HttpContextDataView view = HttpContextData::get_view(p);
            return !view.splitter_snapshots[0] and !view.splitter_snapshots[1] and
                !view.splitter_snapshots[2];
        })());
        return current_section->get_classic_buffer(buffer_info);
    }

    if (is_wire_reportable_buffer(buffer_info.type))
    {
        const HttpContextDataView context_data = HttpContextData::get_view(p);
        if (context_data.splitter_snapshots[0] or context_data.splitter_snapshots[1] or
            context_data.splitter_snapshots[2])
        {
            return get_http_tmp_buffer(buffer_info,
                context_data.splitter_snapshots[static_cast<unsigned>(SplitterSlot::SLOT_300)],
                context_data.splitter_snapshots[static_cast<unsigned>(SplitterSlot::SLOT_299)],
                context_data.splitter_snapshots[static_cast<unsigned>(SplitterSlot::SLOT_298)]);
        }
    }

    HttpFlowData* const session_data = http_get_flow_data(p->flow);
    if ((session_data != nullptr) && (session_data->transaction[SRC_CLIENT] != nullptr))
    {
        HttpMsgRequest* const request = session_data->transaction[SRC_CLIENT]->get_request();
        if (request != nullptr)
            return request->get_classic_buffer(buffer_info);
    }

    return Field::FIELD_NULL;
}

const Field& HttpInspect::http_get_param_buf(Cursor& c, const Packet* p,
    const HttpParam& param) const
{
    HttpMsgSection* const current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return Field::FIELD_NULL;

    return current_section->get_param_buffer(c, param);
}

// cppcheck-suppress unusedFunction ; supplied as a pointer-to-member rule-option callback
int32_t HttpInspect::http_get_num_headers(const Packet* p,
    const HttpBufferInfo& buffer_info) const
{
    const HttpMsgSection* const current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return STAT_NOT_PRESENT;

    return current_section->get_num_headers(buffer_info);
}

// cppcheck-suppress unusedFunction ; supplied as a pointer-to-member rule-option callback
int32_t HttpInspect::http_get_max_header_line(const Packet* p,
    const HttpBufferInfo& buffer_info) const
{
    const HttpMsgSection* const current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return STAT_NOT_PRESENT;

    return current_section->get_max_header_line(buffer_info);
}

// cppcheck-suppress unusedFunction ; supplied as a pointer-to-member rule-option callback
int32_t HttpInspect::http_get_num_cookies(const Packet* p,
    const HttpBufferInfo& buffer_info) const
{
    const HttpMsgSection* const current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return STAT_NOT_PRESENT;

    return current_section->get_num_cookies(buffer_info);
}

VersionId HttpInspect::http_get_version_id(const Packet* p,
    const HttpBufferInfo& buffer_info) const
{
    const HttpMsgSection* const current_section = HttpContextData::get_snapshot(p);

    if (current_section == nullptr)
        return VERS__NOT_PRESENT;

    return current_section->get_version_id(buffer_info);
}

HttpCommon::SectionType HttpInspect::get_type_expected(snort::Flow* flow, HttpCommon::SourceId source_id) const
{
    const HttpFlowData* session_data = http_get_flow_data(flow);
    return session_data->get_type_expected(source_id);
}

void HttpInspect::finish_hx_body(snort::Flow* flow, HttpCommon::SourceId source_id, HttpCommon::HXBodyState state,
    bool clear_partial_buffer) const
{
    HttpFlowData* session_data = http_get_flow_data(flow);
    session_data->finish_hx_body(source_id, state, clear_partial_buffer);
}

void HttpInspect::set_hx_body_state(snort::Flow* flow, HttpCommon::SourceId source_id, HttpCommon::HXBodyState state) const
{
    HttpFlowData* session_data = http_get_flow_data(flow);
    session_data->set_hx_body_state(source_id, state);
}

void HttpInspect::signal_request_line_invalid(snort::Flow* flow, HttpCommon::SourceId source_id,
    HttpEnums::RequestLineInvalidReasonCode reason) const
{
    const HttpFlowData* const session_data = http_get_flow_data(flow);

    HttpModule::increment_peg_counts(PEG_REQUEST_LINE_NOT_VALID);

    if (session_data)
    {
        if (!session_data->events[source_id]->create_event_if_new(EVENT_REQUEST_LINE_NOT_VALID))
            return;
    }
    else
        DetectionEngine::queue_event(HTTP_GID, EVENT_REQUEST_LINE_NOT_VALID);

    HttpContextData::capture_splitter(SplitterSlot::SLOT_300, HttpContextData::CaptureMode::FirstWriteWins,
        [&](HttpSplitterSnapshot& snap)
    {
        snap.reason_code_detail_300 = reason;
        snap.version_id = HttpStreamSplitter::get_httpx_version_id(
            session_data ? session_data->for_httpx : true, flow);
    });
}

bool HttpInspect::get_fp_buf(InspectionBuffer::Type ibt, Packet* p, InspectionBuffer& b)
{
    assert(ibt == InspectionBuffer::IBT_VBA or ibt == InspectionBuffer::IBT_JS_DATA);

    if (get_latest_is(p) == PS_NONE)
        return false;

    return get_buf(ibt, p, b);
}

// cppcheck-suppress constParameterPointer
int HttpInspect::get_xtra_trueip(Flow* flow, uint8_t** buf, uint32_t* len, uint32_t* type)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(flow);

    if (current_section == nullptr)
        return 0;

    HttpMsgHeader* const req_header = current_section->get_header(SRC_CLIENT);
    if (req_header == nullptr)
        return 0;
    const Field& true_ip = req_header->get_true_ip_addr();
    if (true_ip.length() <= 0)
        return 0;

    *buf = const_cast<uint8_t*>(true_ip.start());
    *len = true_ip.length();
    *type = (*len == 4) ? EVENT_INFO_XFF_IPV4 : EVENT_INFO_XFF_IPV6;
    return 1;
}

// cppcheck-suppress constParameterPointer
int HttpInspect::get_xtra_uri(Flow* flow, uint8_t** buf, uint32_t* len, uint32_t* type)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(flow);

    if (current_section == nullptr)
        return 0;

    HttpMsgRequest* const request = current_section->get_request();
    if (request == nullptr)
        return 0;
    const Field& uri = request->get_uri_norm_classic();
    if (uri.length() <= 0)
        return 0;

    *buf = const_cast<uint8_t*>(uri.start());
    *len = uri.length();
    *type = EVENT_INFO_HTTP_URI;

    return 1;
}

// cppcheck-suppress constParameterPointer
int HttpInspect::get_xtra_host(Flow* flow, uint8_t** buf, uint32_t* len, uint32_t* type)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(flow);

    if (current_section == nullptr)
        return 0;

    HttpMsgHeader* const req_header = current_section->get_header(SRC_CLIENT);
    if (req_header == nullptr)
        return 0;
    const Field& host = req_header->get_header_value_norm(HEAD_HOST);
    if (host.length() <= 0)
        return 0;

    *buf = const_cast<uint8_t*>(host.start());
    *len = host.length();
    *type = EVENT_INFO_HTTP_HOSTNAME;

    return 1;
}

// The name of this method reflects its legacy purpose. We actually return the normalized data
// from a response message body which may include other forms of normalization in addition to
// JavaScript normalization. But if you don't turn JavaScript normalization on you get nothing.
// cppcheck-suppress constParameterPointer
int HttpInspect::get_xtra_jsnorm(Flow* flow, uint8_t** buf, uint32_t* len, uint32_t* type)
{
    HttpMsgSection* current_section = HttpContextData::get_snapshot(flow);

    if ((current_section == nullptr) ||
        (current_section->get_source_id() != SRC_SERVER) ||
        !current_section->get_params()->js_norm_param.normalize_javascript)
        return 0;

    HttpMsgBody* const body = current_section->get_body();
    if (body == nullptr)
        return 0;
    assert((void*)body == (void*)current_section);
    const Field& detect_data = body->get_detect_data();
    if (detect_data.length() <= 0)
        return 0;

    *buf = const_cast<uint8_t*>(detect_data.start());
    *len = detect_data.length();
    *type = EVENT_INFO_JSNORM_DATA;

    return 1;
}

void HttpInspect::disable_detection(Packet* p)
{
    const HttpFlowData* session_data = http_get_flow_data(p->flow);
    if (!session_data->for_httpx)
    {
        assert(p->context);
        DetectionEngine::disable_all(p);
    }
}

HttpFlowData* HttpInspect::http_get_flow_data(const Flow* flow)
{
    if (flow->stream_intf)
        return static_cast<HttpFlowData*>(flow->stream_intf->get_stream_flow_data(flow));
    else
        return static_cast<HttpFlowData*>(flow->get_flow_data(HttpFlowData::inspector_id));
}

void HttpInspect::http_set_flow_data(Flow* flow, HttpFlowData* flow_data)
{
    if (flow->stream_intf)
        flow->stream_intf->set_stream_flow_data(flow, flow_data);
    else
        flow->set_flow_data(flow_data);
}

void HttpInspect::eval(Packet* p)
{
    const SourceId source_id = p->is_from_client() ? SRC_CLIENT : SRC_SERVER;
    eval(p, source_id, p->data, p->dsize);
}

void HttpInspect::eval(Packet* p, SourceId source_id, const uint8_t* data, uint16_t dsize)
{
    Profile profile(HttpModule::get_profile_stats());

    HttpFlowData* session_data = http_get_flow_data(p->flow);
    if (session_data == nullptr)
    {
        assert(false);
        return;
    }

    // FIXIT-M Workaround for unexpected eval() calls. Currently asserting when stream_user is in
    // use due to calls to HttpInspect::eval on the raw stream_user packet
    if ((session_data->section_type[source_id] == SEC__NOT_COMPUTE) ||
        (session_data->type_expected[source_id] == SEC_ABORT)       ||
        (session_data->octets_reassembled[source_id] != dsize))
    {
        //assert(session_data->type_expected[source_id] != SEC_ABORT);
        //assert(session_data->section_type[source_id] != SEC__NOT_COMPUTE);
        //assert(session_data->octets_reassembled[source_id] == dsize);
        session_data->type_expected[source_id] = SEC_ABORT;
        return;
    }

    if (!session_data->for_httpx)
        HttpModule::increment_peg_counts(PEG_TOTAL_BYTES, dsize);

    session_data->octets_reassembled[source_id] = STAT_NOT_PRESENT;

    // Don't make pkt_data for headers, request and response available to detection
    if ((session_data->section_type[source_id] == SEC_HEADER) ||
        (session_data->section_type[source_id] == SEC_TRAILER) ||
        (session_data->section_type[source_id] == SEC_REQUEST) ||
        (session_data->section_type[source_id] == SEC_STATUS))
    {
        p->set_detect_limit(0);
    }

    // Limit alt_dsize of message body sections to request/response depth
    // p->dsize is not a typo. The actual value on the reassembled packet is what matters for this purpose.
    if ((session_data->detect_depth_remaining[source_id] > 0) &&
        (session_data->detect_depth_remaining[source_id] < p->dsize))
    {
        p->set_detect_limit(session_data->detect_depth_remaining[source_id]);
    }

    if ( !session_data->is_for_httpx() )
        HttpContextData::claim_pending_section_buffer(p->context, data);

    process(data, dsize, p->flow, source_id, true, p);

    // Detection was done in process()
    if (!session_data->for_httpx)
        disable_detection(p);

    // If current transaction is complete then we are done with it. This is strictly a memory
    // optimization not necessary for correct operation.
    if ((source_id == SRC_SERVER) && (session_data->type_expected[SRC_SERVER] == SEC_STATUS) &&
         session_data->transaction[SRC_SERVER]->final_response())
    {
        HttpTransaction::delete_transaction(session_data->transaction[SRC_SERVER], session_data);
        session_data->transaction[SRC_SERVER] = nullptr;
    }

    // Whenever we process a packet we set these flags. If someone asks for an extra data
    // buffer the JIT code will figure out if we actually have it.
    SetExtraData(p, xtra_trueip_id);
    SetExtraData(p, xtra_uri_id);
    SetExtraData(p, xtra_host_id);
    SetExtraData(p, xtra_jsnorm_id);
}

void HttpInspect::process(const uint8_t* data, const uint16_t dsize, Flow* const flow, SourceId source_id,
    bool buf_owner, Packet* p) const
{
    HttpMsgSection* current_section;
    HttpFlowData* session_data = http_get_flow_data(flow);

    switch (session_data->partial_flush[source_id])
    {
    case PF_NONE:
        HttpModule::increment_peg_counts(PEG_INSPECT);
        break;
    case PF_DETECT:
        HttpModule::increment_peg_counts(PEG_PARTIAL_INSPECT);
        break;
    case PF_PUBLISH:
        HttpModule::increment_peg_counts(PEG_PARTIAL_PUBLISH);
        break;
    default:
        assert(false);
        HttpModule::increment_peg_counts(PEG_INSPECT);
        break;
    }

    switch (session_data->section_type[source_id])
    {
    case SEC_REQUEST:
        current_section = new HttpMsgRequest(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_STATUS:
        current_section = new HttpMsgStatus(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_HEADER:
        current_section = new HttpMsgHeader(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_BODY_CL:
        current_section = new HttpMsgBodyCl(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_BODY_OLD:
        current_section = new HttpMsgBodyOld(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_BODY_CHUNK:
        current_section = new HttpMsgBodyChunk(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_BODY_HX:
        current_section = new HttpMsgBodyHX(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    case SEC_TRAILER:
        current_section = new HttpMsgTrailer(
            data, dsize, session_data, source_id, buf_owner, flow, params);
        break;
    default:
        assert(false);
        if (buf_owner)
        {
            delete[] data;
        }
        return;
    }

    current_section->analyze();
    current_section->gen_events();
    if (session_data->partial_flush[source_id] == PF_NONE)
        current_section->update_flow();
    session_data->section_type[source_id] = SEC__NOT_COMPUTE;

#ifdef REG_TEST
    if (HttpTestManager::use_test_output(HttpTestManager::IN_HTTP))
    {
        current_section->print_section(HttpTestManager::get_output_file());
        fflush(HttpTestManager::get_output_file());
        if (HttpTestManager::use_test_input(HttpTestManager::IN_HTTP))
        {
            printf("Finished processing section from test %" PRIi64 "\n",
                HttpTestManager::get_test_number());
        }
        fflush(stdout);
    }
#endif

    current_section->publish(pub_id);
    if (p != nullptr)
    {
        const PduSection pdu_section = current_section->get_inspection_section();
        p->set_pdu_section(pdu_section);
    }

    const bool skip_detection = (session_data->partial_flush[source_id] == PF_PUBLISH);

    if (!skip_detection && current_section->run_detection(p))
    {
#ifdef REG_TEST
        if (HttpTestManager::use_test_output(HttpTestManager::IN_HTTP))
        {
            fprintf(HttpTestManager::get_output_file(), "Sent to detection %hu octets\n\n",
                dsize);
            fflush(HttpTestManager::get_output_file());
        }
#endif
    }
}

void HttpInspect::clear(Packet* p)
{
    Profile profile(HttpModule::get_profile_stats());

    HttpFlowData* const session_data = http_get_flow_data(p->flow);

    if (session_data == nullptr)
    {
        assert(false);
        return;
    }

    HttpMsgSection* current_section = nullptr;
    if(p->flow->stream_intf)
    {
        current_section = static_cast<HttpMsgSection*>(
            p->flow->stream_intf->get_hi_msg_section(p->flow));
        assert(current_section != nullptr);
        p->flow->stream_intf->set_hi_msg_section(p->flow, nullptr);
    }
    else
        current_section = HttpContextData::clear_snapshot(p->context);

    if ( current_section == nullptr )
    {
        HttpContextData::clear_tmp_buffers(p->context);
        //assert(false); //FIXIT-M This happens with stream_user
        return;
    }

    clear(p, session_data, current_section);
}

void HttpInspect::clear(Packet* p, HttpFlowData* session_data, HttpMsgSection* current_section)
{
    current_section->clear();
    HttpContextData::clear_tmp_buffers(p->context);
    HttpTransaction* current_transaction = current_section->get_transaction();

    current_transaction->garbage_collect();
    session_data->garbage_collect();

    if (session_data->cutover_on_clear)
    {
        Flow* flow = p->flow;
        flow->set_service(p, nullptr);
        flow->free_flow_data(HttpFlowData::inspector_id);
    }
}

const uint8_t* HttpInspect::adjust_log_packet(Packet* p, uint16_t& length)
{
    const HttpMsgSection* current_section = HttpContextData::get_snapshot(p);
    if (current_section == nullptr ||
        current_section->get_inspection_section() != PS_HEADER)
        return nullptr;

    HttpMsgSection* other_section = nullptr;
    unsigned id;
    if (current_section == current_section->get_header(SRC_CLIENT))
    {
        other_section = current_section->get_request();
        id = HTTP_BUFFER_RAW_REQUEST;
    }
    else if (current_section == current_section->get_header(SRC_SERVER))
    {
        other_section = current_section->get_status();
        id = HTTP_BUFFER_RAW_STATUS;
    }
    else
        return nullptr;

    assert(other_section != nullptr);
    if (other_section == nullptr)
        return nullptr;

    const Field& start_line = other_section->get_classic_buffer(id, 0, 0);
    if (start_line.length() > 0)
    {
        static const uint8_t END_HEADERS[] = "\r\n\r\n";
        static const size_t END_HEADERS_LEN = 4;
        static const uint8_t* END_START_LINE = END_HEADERS;
        static const size_t END_START_LINE_LEN = 2;

        const struct { const uint8_t* data; const size_t len; } frags[] =
        {
            { start_line.start(), (size_t) start_line.length() },
            { END_START_LINE, END_START_LINE_LEN },
            { p->data, p->dsize },
            { END_HEADERS, END_HEADERS_LEN }
        };
        const uint frags_cnt = sizeof(frags)/sizeof(frags[0]);

        uint8_t* data = new uint8_t[start_line.length() + END_START_LINE_LEN +
                                    p->dsize + END_HEADERS_LEN];

        uint8_t* dst = data;
        for (uint i = 0; i < frags_cnt; i++)
        {
            memcpy(dst, frags[i].data, frags[i].len);
            dst += frags[i].len;
        }

        length = dst - data;
        return data;
    }

    return nullptr;
}
