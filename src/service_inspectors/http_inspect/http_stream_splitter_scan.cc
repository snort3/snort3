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
// http_stream_splitter_scan.cc author Tom Peters <thopeter@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "http_stream_splitter.h"

#include <algorithm>
#include <cstring>

#include "detection/detection_engine.h"
#include "detection/detection_timeline.h"
#include "main/thread_config.h"
#include "packet_io/active.h"
#include "protocols/packet.h"

#include "http_cache_data.h"
#include "http_common.h"
#include "http_compress_stream.h"
#include "http_context_data.h"
#include "http_cutter.h"
#include "http_enum.h"
#include "http_inspect.h"
#include "http_module.h"
#include "http_msg_header.h"
#include "http_msg_request.h"
#include "http_msg_section.h"
#include "http_test_input.h"
#include "http_transaction.h"
#include "service_inspectors/http2_inspect/http2_flow_data.h"

using namespace snort;
using namespace HttpCommon;
using namespace HttpEnums;

static const unsigned WDT_MASK = 7; // kick watchdog once for every 8 scan iterations

// Convenience function. All housekeeping that must be done before we can return FLUSH to stream.
void HttpStreamSplitter::prepare_flush(HttpFlowData* session_data, uint32_t* flush_offset,
    SectionType section_type, uint32_t num_flushed, uint32_t num_excess, int32_t num_head_lines,
    bool is_broken_chunk, uint32_t num_good_chunks, uint32_t octets_seen) const
{
    session_data->section_type[source_id] = section_type;
    session_data->num_excess[source_id] = num_excess;
    session_data->num_head_lines[source_id] = num_head_lines;
    session_data->is_broken_chunk[source_id] = is_broken_chunk;
    session_data->num_good_chunks[source_id] = num_good_chunks;
    session_data->octets_expected[source_id] = octets_seen + num_flushed;

    if ( session_data->compress[source_id] != nullptr and section_type == SEC_DISCARD )
    {
        session_data->free_buf(session_data->partial_buffer[source_id],
            session_data->partial_buffer_size[source_id]);
        session_data->partial_buffer_length[source_id] = 0;
    }

    if (flush_offset != nullptr)
    {
#ifdef REG_TEST
        if (HttpTestManager::use_test_input(HttpTestManager::IN_HTTP))
        {
            HttpTestManager::get_test_input_source()->flush(num_flushed);
        }
        else
#endif
        *flush_offset = num_flushed;
    }
}

HttpCutter* HttpStreamSplitter::get_cutter(SectionType type,
    HttpFlowData* session_data) const
{
    switch (type)
    {
    case SEC_REQUEST:
        return new HttpRequestCutter;
    case SEC_STATUS:
        if (session_data->expected_trans_num[SRC_SERVER] == session_data->zero_nine_expected)
            return new HttpZeroNineCutter;

        return new HttpStatusCutter;
    case SEC_HEADER:
    case SEC_TRAILER:
        return new HttpHeaderCutter;
    case SEC_BODY_CL:
        return new HttpBodyClCutter(session_data->data_length[source_id],
            session_data->accelerated_blocking[source_id],
            my_inspector->script_finder,
            session_data, source_id);
    case SEC_BODY_CHUNK:
        return new HttpBodyChunkCutter(my_inspector->params->maximum_chunk_length,
            session_data->accelerated_blocking[source_id],
            my_inspector->script_finder,
            session_data, source_id);
    case SEC_BODY_OLD:
        return new HttpBodyOldCutter(session_data->accelerated_blocking[source_id],
            my_inspector->script_finder, session_data, source_id);
    case SEC_BODY_HX:
        return new HttpBodyHXCutter(session_data->data_length[source_id],
            session_data->accelerated_blocking[source_id],
            my_inspector->script_finder, session_data, source_id);
    default:
        assert(false);
        return nullptr;
    }
}

// FIXIT-M this function is shared code that needs to get rolled up into a utility that supports
// HI, H2I, and future service inspectors
StreamSplitter::Status HttpStreamSplitter::status_value(StreamSplitter::Status ret_val, bool http2)
{
    UNUSED(http2);
#ifdef REG_TEST
    const HttpTestManager::INPUT_TYPE type =
        http2 ? HttpTestManager::IN_HTTP2 : HttpTestManager::IN_HTTP;
    if (HttpTestManager::use_test_output(type))
    {
        fprintf(HttpTestManager::get_output_file(), "%sscan() returning status %d\n",
            http2 ? "HTTP/2 ": "", ret_val);
        fflush(HttpTestManager::get_output_file());
    }
    if (HttpTestManager::use_test_input(type))
    {
        return StreamSplitter::FLUSH;
    }
#endif
    return ret_val;
}

StreamSplitter::Status HttpStreamSplitter::scan(Packet* pkt, const uint8_t* data, uint32_t length,
    uint32_t, uint32_t* flush_offset)
{
    return scan(pkt->flow, data, length, flush_offset, pkt);
}

StreamSplitter::Status HttpStreamSplitter::handle_zero_nine(Flow* flow, HttpFlowData* session_data, const uint8_t* data, uint32_t length,
    uint32_t* flush_offset, SectionType& type, HttpCutter*& cutter)
{
    // Didn't match status line, this is a 0.9 response.
    // Delete ZeroNineCutter, save the amount of bytes that should be resent to BodyOld
    const uint32_t prev_scan_match = cutter->get_octets_seen();
    delete cutter;
    cutter = nullptr;

    // 0.9 response is a body that runs to connection end with no headers.
    // Processing this imaginary empty headers allows
    // us to overcome this limitation and reuse the entire HTTP infrastructure.
    session_data->version_id[source_id] = VERS_0_9;
    session_data->status_code_num = 200;
    HttpModule::increment_peg_counts(PEG_RESPONSE);
    prepare_flush(session_data, nullptr, SEC_HEADER, 0, 0, 0, false, 0, 0);
    my_inspector->process(reinterpret_cast<const uint8_t*>(""), 0, flow, SRC_SERVER,
        false, nullptr);
    session_data->transaction[SRC_SERVER]->clear_section();
    HttpContextData* hcd = static_cast<HttpContextData*>(
        DetectionEngine::get_data(HttpContextData::ips_id));
    assert(hcd != nullptr);
    if (hcd == nullptr)
    {
        type = SEC_ABORT;
        return status_value(StreamSplitter::ABORT);
    }
    hcd->clear();

    // Call BodyOldCutter
    StreamSplitter::Status status;
    if (prev_scan_match)
    {
        assert(prev_scan_match < HttpZeroNineCutter::match_size);
        uint8_t* buffer = new uint8_t[length + prev_scan_match];
        memcpy (buffer, HttpZeroNineCutter::match, prev_scan_match);
        memcpy (buffer + prev_scan_match, data, length);
        status = call_cutter(flow, session_data, buffer, length + prev_scan_match, flush_offset, type);
        delete[] buffer;
    }
    else
        status = call_cutter(flow, session_data, data, length, flush_offset, type);

    return status;
}

VersionId HttpStreamSplitter::get_httpx_version_id(bool for_httpx, const Flow* flow)
{
    if (!for_httpx)
        return VERS__NOT_PRESENT;

    return flow->get_flow_data(Http2FlowData::inspector_id) ? VERS_2_0 : VERS_3_0;
}

// see dev_notes_splitter_buffers.txt
enum class ReportPath : unsigned char { WireSnapshot, DeferredEval };

static ReportPath classify_report_path(ScanResult cut_result)
{
    switch (cut_result)
    {
    case SCAN_FOUND:
    case SCAN_FOUND_PIECE:
    case SCAN_FOUND_PENDING:
        return ReportPath::DeferredEval;
    default:
        return ReportPath::WireSnapshot;
    }
}

static bool section_exhausted(const HttpCutter* cutter, ScanResult cut_result)
{
    switch (cut_result)
    {
    case SCAN_NOT_FOUND:
    case SCAN_NOT_FOUND_ACCELERATE:
    case SCAN_NOT_FOUND_PARTIAL_PUBLISH:
        return cutter->get_octets_seen() == MAX_OCTETS;
    default:
        return false;
    }
}

static void count_once_per_request(bool& counted, PEG_COUNT peg)
{
    if (!counted)
    {
        counted = true;
        HttpModule::increment_peg_counts(peg);
    }
}

void HttpStreamSplitter::capture_splitter_snapshot(HttpFlowData* session_data,
    const HttpCutter* cutter, ScanResult cut_result, SectionType type, const Flow* flow,
    const uint8_t* data, uint32_t cut_length, bool capture_300, bool check_299,
    bool check_298, bool exhausted) const
{
    uint32_t section_size = cutter->get_octets_seen();
    assert(section_size <= MAX_OCTETS);

    auto current_fragment_len = [&](uint32_t limit)
    { return scan_to_terminator(data, limit); };

    if (cut_result == SCAN_FOUND or cut_result == SCAN_FOUND_PIECE)
        section_size += cutter->get_num_flush();

    const uint32_t report_section_size = (cut_result == SCAN_ABORT) ?
        std::min(static_cast<uint32_t>(MAX_OCTETS), section_size + current_fragment_len(cut_length)) :
        section_size;

    const ReportPath report_path = classify_report_path(cut_result);

    // call_cutter() also aborts an exhausted section, in the switch that runs after this
    const bool terminal = cut_result == SCAN_ABORT or exhausted;

    if (capture_300)
    {
        // a non-terminal result goes on to a section that counts it
        if (terminal)
            HttpModule::increment_peg_counts(PEG_REQUEST_LINE_NOT_VALID);

        if (!session_data->events[SRC_CLIENT]->is_event_suppressed(EVENT_REQUEST_LINE_NOT_VALID))
        {
            HttpContextData::capture_splitter(SplitterSlot::SLOT_300, HttpContextData::CaptureMode::FirstWriteWins,
                [&](HttpSplitterSnapshot& snap)
            {
                const uint32_t fragment_len = current_fragment_len(cut_length);

                snap.reason_code_detail_300 = cutter->get_request_line_invalid_reason();
                snap.request_size = compute_request_size(session_data, type, report_section_size);
                snap.request_line_length = compute_request_line_length(cutter, session_data,
                    report_section_size, data, cut_length);
                snap.version_id = get_httpx_version_id(session_data->for_httpx, flow);

                const uint32_t raw_len = std::min(fragment_len,
                    static_cast<uint32_t>(MAX_REQUEST_LINE_LOG_LEN));
                if (raw_len > 0)
                    snap.set_raw_request_line(data, static_cast<uint16_t>(raw_len));
            });

            if (report_path == ReportPath::WireSnapshot)
                session_data->events[SRC_CLIENT]->create_event_if_new(EVENT_REQUEST_LINE_NOT_VALID);
        }
    }

    const uint32_t length_upper_bound = session_data->for_httpx ? cut_length : report_section_size;

    if (check_299 and length_upper_bound > static_cast<uint32_t>(my_inspector->params->max_request_line_length))
    {
        const uint32_t current = compute_request_line_length(cutter, session_data, report_section_size,
            data, cut_length);
        if (current > static_cast<uint32_t>(my_inspector->params->max_request_line_length))
        {
            count_once_per_request(session_data->request_line_length_counted,
                PEG_MAX_REQUEST_LINE_EXCEEDED);

            if (report_path == ReportPath::WireSnapshot)
            {
                if (session_data->events[SRC_CLIENT]->create_event_if_new(
                    HttpEnums::EVENT_REQUEST_LINE_LENGTH_TOO_LONG))
                {
                    HttpContextData::capture_splitter(SplitterSlot::SLOT_299, HttpContextData::CaptureMode::Refresh,
                        [&](HttpSplitterSnapshot& snap)
                    {
                        snap.request_size = compute_request_size(session_data, type, report_section_size);
                        snap.request_line_length = current;
                        snap.version_id = get_httpx_version_id(session_data->for_httpx, flow);

                        const uint32_t raw_len = current_fragment_len(std::min(cut_length,
                            static_cast<uint32_t>(MAX_REQUEST_LINE_LOG_LEN)));
                        if (raw_len > 0)
                            snap.set_raw_request_line(data, static_cast<uint16_t>(raw_len));
                        else
                            snap.raw_request_line_len = 0;
                    });
                }
            }
            else
                HttpContextData::latch_pending_length_299(current, !session_data->is_for_httpx());
        }
    }

    if (check_298)
    {
        const uint32_t current = compute_request_size(session_data, type, report_section_size);
        if (current > static_cast<uint32_t>(my_inspector->params->max_request_size))
        {
            count_once_per_request(session_data->request_size_counted,
                PEG_MAX_REQUEST_SIZE_EXCEEDED);

            if (report_path == ReportPath::WireSnapshot)
            {
                if (session_data->events[SRC_CLIENT]->create_event_if_new(
                    HttpEnums::EVENT_REQUEST_SIZE_TOO_LONG))
                {
                    HttpContextData::capture_splitter(SplitterSlot::SLOT_298, HttpContextData::CaptureMode::Refresh,
                        [&](HttpSplitterSnapshot& snap)
                    {
                        snap.request_size = current;
                        snap.version_id = get_httpx_version_id(session_data->for_httpx, flow);
                        if (type == SEC_REQUEST)
                            snap.request_line_length =
                                compute_request_line_length(cutter, session_data, report_section_size,
                                    data, cut_length);
                        else
                        {
                            const HttpTransaction* const txn = session_data->transaction[SRC_CLIENT];
                            const HttpMsgRequest* const req = txn ? txn->get_request() : nullptr;
                            snap.request_line_length = req ? req->get_start_line_length() : 0;
                        }
                    });
                }
            }
            else if (type == SEC_REQUEST)
                HttpContextData::latch_pending_size_298(current, !session_data->is_for_httpx());
            else
            {
                HttpTransaction* const txn = session_data->transaction[SRC_CLIENT];
                if (txn and !txn->has_pending_size_298())
                    txn->set_pending_size_298(current);
            }
        }
    }
}

// The decoded body went over max_request_body_size in this cut: inspect it now, as script detection does
bool HttpStreamSplitter::crossed_max_request_body_size(const HttpFlowData* session_data,
    const HttpCutter* cutter, uint64_t octets_before) const
{
    const uint64_t limit = static_cast<uint64_t>(my_inspector->params->max_request_body_size);

    if (octets_before > limit or cutter->get_body_octets() <= limit)
        return false;

    const HttpTransaction* const txn = session_data->transaction[SRC_CLIENT];
    if (txn == nullptr)
        return false;

    // Only MIME processing in eval can tell which octets are uncounted file uploads
    HttpMsgHeader* const header = txn->get_header(SRC_CLIENT);
    return session_data->mime_state[SRC_CLIENT] == nullptr or header == nullptr or
        header->get_content_type() != CT_MULTIPART_FORM_DATA;
}

StreamSplitter::Status HttpStreamSplitter::call_cutter(Flow* flow, HttpFlowData* session_data, const uint8_t* data, uint32_t length,
    uint32_t* flush_offset, SectionType& type)
{
    HttpCutter*& cutter = session_data->cutter[source_id];
    if (cutter == nullptr)
        cutter = get_cutter(type, session_data);

    const uint32_t max_length = MAX_OCTETS - cutter->get_octets_seen();
    const uint32_t cut_length = (length <= max_length) ? length : max_length;
    const bool check_body_size = source_id == SRC_CLIENT and is_body(type) and
        my_inspector->params->max_request_body_size > 0;
    const uint64_t body_octets_before = check_body_size ? cutter->get_body_octets() : 0;
    ScanResult cut_result = cutter->cut(data, cut_length,
        session_data->get_infractions(source_id), session_data->events[source_id],
        session_data->section_size_target[source_id],
        session_data->stretch_section_to_packet[source_id],
        session_data->hx_body_state[source_id]);

    const bool exhausted = section_exhausted(cutter, cut_result);

    if (source_id == SRC_CLIENT)
    {
        const bool capture_300 = cutter->queued_request_line_not_valid();
        const bool check_299 = type == SEC_REQUEST and
            my_inspector->params->max_request_line_length > 0;
        const bool check_298 = !is_body(type) and my_inspector->params->max_request_size > 0;

        if (capture_300 or check_299 or check_298)
            capture_splitter_snapshot(session_data, cutter, cut_result, type, flow, data,
                cut_length, capture_300, check_299, check_298, exhausted);
    }

    switch (cut_result)
    {
    case SCAN_NOT_FOUND:
    case SCAN_NOT_FOUND_ACCELERATE:
    case SCAN_NOT_FOUND_PARTIAL_PUBLISH:
        if (exhausted)
        {
            *session_data->get_infractions(source_id) += INF_ENDLESS_HEADER;
            auto event = HttpEnums::EVENT_HEADERS_TOO_LONG;

            if (session_data ->type_expected[source_id] == HttpCommon::SEC_REQUEST)
                event = HttpEnums::EVENT_REQ_TOO_LONG;
            else if (session_data ->type_expected[source_id] == HttpCommon::SEC_STATUS)
                event = HttpEnums::EVENT_STAT_TOO_LONG;

            HttpInspect::create_event(my_inspector->get_pub_id(), flow, *session_data,
                source_id, event);
            HttpInspect::create_event(my_inspector->get_pub_id(), flow, *session_data,
                source_id, EVENT_LOSS_OF_SYNC);
            type = SEC_ABORT;
            delete cutter;
            cutter = nullptr;
            return status_value(StreamSplitter::ABORT);
        }

        if (source_id == SRC_CLIENT)
        {
            int64_t partial_depth = 0;
            auto params = my_inspector->params;

            if (type == SEC_HEADER || type == SEC_REQUEST)
            {
                if (params->partial_depth_header != 0 && !session_data->for_httpx)
                    partial_depth = params->partial_depth_header;
            }
            else if (is_body(type))
            {
                if (params->partial_depth_body != 0 &&
                    (params->partial_depth_body == -1 || cutter->get_num_flush() == 0))
                    partial_depth = params->partial_depth_body;
            }

            if (partial_depth == -1 || cutter->get_octets_seen() < partial_depth)
            {
                static const uint64_t MAX_PARTIAL_FLUSH_COUNTER = 20;
                if (++session_data->partial_flush_counter == MAX_PARTIAL_FLUSH_COUNTER)
                    session_data->events[source_id]->create_event(HttpEnums::EVENT_MAX_PARTIAL_FLUSH);
                cut_result = SCAN_NOT_FOUND_ACCELERATE;
            }
            else if (check_body_size and crossed_max_request_body_size(session_data, cutter, body_octets_before))
                cut_result = SCAN_NOT_FOUND_ACCELERATE;
        }

        if (cut_result == SCAN_NOT_FOUND_ACCELERATE ||
            cut_result == SCAN_NOT_FOUND_PARTIAL_PUBLISH)
        {
            // publish-only partial flush uses the full scanned segment length,
            // not SSE boundary-aligned offset.
            prep_partial_flush(flow, length, cutter->get_num_excess(), cutter->get_num_head_lines(),
                (cut_result == SCAN_NOT_FOUND_ACCELERATE) ? PF_DETECT : PF_PUBLISH);
#ifdef REG_TEST
            if (!HttpTestManager::use_test_input(HttpTestManager::IN_HTTP))
#endif
                *flush_offset = length;
            return status_value(StreamSplitter::FLUSH);
        }

        // Wait patiently for more data
        return status_value(StreamSplitter::SEARCH);
    case SCAN_ABORT:
      {
        if (type == SEC_STATUS && session_data->expected_trans_num[SRC_SERVER] == session_data->zero_nine_expected)
            return handle_zero_nine(flow, session_data, data, length, flush_offset, type, cutter);

        const uint32_t cause_sid = cutter->get_abort_event_sid();
        type = SEC_ABORT;
        delete cutter;
        cutter = nullptr;
        HttpInspect::create_event(my_inspector->get_pub_id(), flow, *session_data,
            source_id, EVENT_LOSS_OF_SYNC);

        // The cutter already created the cause-specific built-in.
        HttpInspect::notify_inspection_issue(my_inspector->get_pub_id(), flow, cause_sid);
        return status_value(StreamSplitter::ABORT);
      }
    case SCAN_DISCARD:
    case SCAN_DISCARD_PIECE:
        prepare_flush(session_data, flush_offset, SEC_DISCARD, cutter->get_num_flush(), 0, 0,
            false, 0, cutter->get_octets_seen());
        if (cut_result == SCAN_DISCARD)
        {
            delete cutter;
            cutter = nullptr;
        }
        else
            cutter->soft_reset();
        return status_value(StreamSplitter::FLUSH);
    case SCAN_FOUND:
    case SCAN_FOUND_PIECE:
    case SCAN_FOUND_PENDING:
      {
        session_data->partial_flush_counter = 0;
        const uint32_t flush_octets = cutter->get_num_flush();
        prepare_flush(session_data, flush_offset, type, flush_octets, cutter->get_num_excess(),
            cutter->get_num_head_lines(), cutter->get_is_broken_chunk(),
            cutter->get_num_good_chunks(), cutter->get_octets_seen());
        if (cut_result == SCAN_FOUND)
        {
            delete cutter;
            cutter = nullptr;
        }
        else if (cut_result == SCAN_FOUND_PIECE)
            cutter->soft_reset();
        return status_value(StreamSplitter::FLUSH);
      }
    default:
        assert(false);
        type = SEC_ABORT;
        delete cutter;
        cutter = nullptr;
        return status_value(StreamSplitter::ABORT);
    }
}

uint32_t HttpStreamSplitter::compute_request_line_length(const HttpCutter* const& cutter,
    const HttpFlowData* session_data, uint32_t section_size, const uint8_t* data,
    uint32_t cut_length)
{
    if (session_data->for_httpx)
    {
        const uint32_t suffix_len = static_cast<uint32_t>(HX_REQUEST_LINE_SUFFIX_LEN);
        const uint32_t line_len = scan_to_terminator(data, cut_length);

        if (data != nullptr and line_len >= suffix_len + 1 and
            memcmp(data + line_len - suffix_len, " HTTP/1.1", suffix_len) == 0)
            return line_len - suffix_len - 1;

        return line_len;
    }

    if (cutter->get_num_excess() > section_size)
        return 0;
    return section_size - cutter->get_num_excess();
}

uint32_t HttpStreamSplitter::scan_to_terminator(const uint8_t* data, uint32_t limit)
{
    if (data == nullptr)
        return 0;

    uint32_t len = 0;
    while (len < limit and data[len] != '\r' and data[len] != '\n')
        len++;

    return len;
}

uint32_t HttpStreamSplitter::compute_request_size(const HttpFlowData* session_data,
    SectionType type, uint32_t current_size)
{
    uint64_t base_size = 0;
    const HttpTransaction* const txn = session_data->transaction[SRC_CLIENT];
    if (txn != nullptr)
    {
        if (type == SEC_HEADER)
            base_size = HttpMsgSection::get_section_len(txn->get_request());
        else if (type == SEC_TRAILER)
            base_size = HttpMsgSection::get_section_len(txn->get_request()) +
                HttpMsgSection::get_section_len(txn->get_header(SRC_CLIENT));
    }

    const uint64_t total_size = current_size + base_size;
    return static_cast<uint32_t>(total_size > UINT32_MAX ? UINT32_MAX : total_size);
}

StreamSplitter::Status HttpStreamSplitter::scan(Flow* flow, const uint8_t* data, uint32_t length,
    uint32_t* flush_offset, Packet* pkt)
{
    Profile profile(HttpModule::get_profile_stats());

    // This is the session state information we share with HttpInspect and store with stream. A
    // session is defined by a TCP connection. Since scan() is the first to see a new TCP
    // connection the new flow data object is created here.
    HttpFlowData* session_data = HttpInspect::http_get_flow_data(flow);

    if (session_data == nullptr)
    {
        HttpInspect::http_set_flow_data(flow, session_data = new HttpFlowData(flow, my_inspector->params));
        HttpModule::increment_peg_counts(PEG_FLOW);
    }

    auto status = implement_scan(flow, data, length, flush_offset, pkt, session_data);

    const auto saved_section_size_target = session_data->section_size_target[source_id];
    const auto saved_stretch = session_data->stretch_section_to_packet[source_id];
    unsigned iterations = 0;

    while ( status == StreamSplitter::FLUSH and flush_offset != nullptr and *flush_offset == 0 )
    {
        if ( !is_body(session_data->section_type[source_id]) or pkt == nullptr or
            session_data->cutter[source_id] == nullptr )
            break;

        unsigned copied = 0;
        const uint32_t saved_partial_raw = session_data->partial_raw_bytes[source_id];
        const uint32_t total = session_data->octets_expected[source_id] - session_data->partial_raw_bytes[source_id];
        session_data->running_total[source_id] = total;
        const auto pdu = reassemble(flow, total, 0, data, 0, PKT_PDU_TAIL, copied);
        session_data->partial_raw_bytes[source_id] = saved_partial_raw;

        if ( pdu.data == nullptr )
        {
            assert(false);
            session_data->type_expected[source_id] = SEC_ABORT;
            delete session_data->cutter[source_id];
            session_data->cutter[source_id] = nullptr;
            return status_value(StreamSplitter::ABORT);
        }

        const auto [inner, section] = [&]()
        {
            Packet* inner = DetectionEngine::set_next_packet(pkt, pkt->flow);
            inner->flow = pkt->flow;
            inner->ptrs = pkt->ptrs;
            inner->proto_bits = pkt->proto_bits;
            inner->packet_flags |= pkt->packet_flags & (PKT_FROM_CLIENT | PKT_FROM_SERVER);
            inner->pkth = pkt->pkth;
            inner->ip_proto_next = static_cast<IpProtocol>(pkt->flow->ip_proto);
            memcpy(inner->layers, pkt->layers, pkt->num_layers * sizeof(Layer));
            inner->num_layers = pkt->num_layers;
            inner->data = pdu.data;
            inner->dsize = pdu.length;

            TimelinePacketKind kind(inner, "other", "http_scan");
            DetectionEngine de;
            DetectionEngine::enable_content(inner);
            my_inspector->eval(inner, source_id, pdu.data, pdu.length);
            return std::make_pair(inner, HttpContextData::get_snapshot(flow, inner->context));
        }();

        if ( flow->stream_intf != nullptr )
            flow->stream_intf->set_hi_msg_section(flow, nullptr);

        if ( section != nullptr )
            my_inspector->clear(inner, session_data, section);

        if ( session_data->section_size_target[source_id] > 0 )
        {
            session_data->section_size_target[source_id] = saved_section_size_target;
            session_data->stretch_section_to_packet[source_id] = saved_stretch;
        }

        if ( (iterations++ & WDT_MASK) == 0 )
            ThreadConfig::preemptive_kick();

        status = implement_scan(flow, data, length, flush_offset, pkt, session_data);
    }

    return status;
}

StreamSplitter::Status HttpStreamSplitter::implement_scan(Flow* flow, const uint8_t* data,
    uint32_t length, uint32_t* flush_offset, Packet* pkt, HttpFlowData* session_data)
{
#ifdef REG_TEST
    if (HttpTestManager::use_test_input(HttpTestManager::IN_HTTP))
    {
        // This block substitutes a completely new data buffer supplied by the test tool in place
        // of the "real" data. It also rewrites the buffer length.
        *flush_offset = length;
        uint8_t* test_data = nullptr;
        HttpTestManager::get_test_input_source()->scan(test_data, length, source_id,
            session_data->seq_num);
        if (length == 0)
            return StreamSplitter::FLUSH;
        data = test_data;
    }
#endif

    SectionType& type = session_data->type_expected[source_id];
    session_data->partial_flush[source_id] = PF_NONE;

    if (type == SEC_ABORT)
        return status_value(StreamSplitter::ABORT);

    // PAF bounds wire scans; HTTP/2 assistant buffers are also bounded.
    if (length > MAX_OCTETS)
    {
        assert(false);
        type = SEC_ABORT;
        return status_value(StreamSplitter::ABORT);
    }

#ifdef REG_TEST
    if (HttpTestManager::use_test_output(HttpTestManager::IN_HTTP) &&
        !HttpTestManager::use_test_input(HttpTestManager::IN_HTTP))
    {
        fprintf(HttpTestManager::get_output_file(), "Scan from flow data %" PRIu64
            " direction %d length %u client port %hu server port %hu\n", session_data->seq_num,
            source_id, length, flow->client_port, flow->server_port);
        fflush(HttpTestManager::get_output_file());
        if (HttpTestManager::get_show_scan())
        {
            Field(length, data).print(HttpTestManager::get_output_file(), "Scan segment");
        }
    }
#endif

    if (session_data->tcp_close[source_id])
    {
        // assert(false); // FIXIT-L This currently happens. Add assert back when problem resolved.
        type = SEC_ABORT;
        return status_value(StreamSplitter::ABORT);
    }

    // If the last request was a CONNECT and we have not yet seen the response, this is early C2S
    // traffic. If there has been a pipeline overflow or underflow we cannot match requests to
    // responses, so there is no attempt to track early C2S traffic.
    if ((source_id == SRC_CLIENT) && (type == SEC_REQUEST) && !session_data->for_httpx &&
        session_data->last_request_was_connect)
    {
        const uint64_t last_request_trans_num = session_data->expected_trans_num[SRC_CLIENT] - 1;
        const bool server_behind_connect =
            (session_data->expected_trans_num[SRC_SERVER] < last_request_trans_num);
        const bool server_expecting_connect_status =
            ((session_data->expected_trans_num[SRC_SERVER] == last_request_trans_num)
            && (session_data->type_expected[SRC_SERVER] == SEC_STATUS));
        const bool pipeline_valid = !session_data->pipeline_overflow &&
            !session_data->pipeline_underflow;

        if ((server_behind_connect || server_expecting_connect_status) && pipeline_valid)
        {
            *session_data->get_infractions(source_id) += INF_EARLY_C2S_TRAFFIC_AFTER_CONNECT;
            session_data->events[source_id]->create_event(EVENT_EARLY_C2S_TRAFFIC_AFTER_CONNECT);
            session_data->last_connect_trans_w_early_traffic =
                session_data->expected_trans_num[SRC_CLIENT] - 1;
        }
        session_data->last_request_was_connect = false;
    }

    HttpModule::increment_peg_counts(PEG_SCAN);

    if (pkt and pkt->is_http_inject_permission_unset())
    {
        if (session_data->type_expected[SRC_SERVER] == SEC_STATUS
            and session_data->cutter[SRC_SERVER] == nullptr)
            pkt->packet_flags |= PKT_HTTP_INJECT_ALLOWED;
        else
            pkt->packet_flags |= PKT_HTTP_INJECT_BLOCKED;
    }

    return call_cutter(flow, session_data, data, length, flush_offset, type);
}
