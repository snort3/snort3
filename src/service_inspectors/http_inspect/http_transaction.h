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
// http_transaction.h author Tom Peters <thopeter@cisco.com>

#ifndef TRANSACTION_H
#define TRANSACTION_H

#include <memory>

#include "http_common.h"
#include "http_context_data.h"
#include "http_enum.h"
#include "http_event.h"
#include "http_flow_data.h"

class HttpMsgRequest;
class HttpMsgStatus;
class HttpMsgHeader;
class HttpMsgTrailer;
class HttpMsgSection;
class HttpMsgBody;
class HttpMsgHeadShared;

class HttpTransaction
{
public:
    ~HttpTransaction();
    static HttpTransaction* attach_my_transaction(HttpFlowData*,
        HttpCommon::SourceId, snort::Flow* const);
    static void delete_transaction(HttpTransaction*, HttpFlowData*);

    unsigned get_pub_id() const
    { return pub_id; }

    HttpMsgRequest* get_request() const { return request; }
    void set_request(HttpMsgRequest* request);

    HttpMsgStatus* get_status() const { return status; }
    void set_status(HttpMsgStatus* status_) { status = status_; }

    HttpMsgHeader* get_header(HttpCommon::SourceId source_id) const { return header[source_id]; }
    void set_header(HttpMsgHeader* header_, HttpCommon::SourceId source_id);

    HttpMsgTrailer* get_trailer(HttpCommon::SourceId source_id) const
    { return trailer[source_id]; }
    void set_trailer(HttpMsgTrailer* trailer_, HttpCommon::SourceId source_id)
    { trailer[source_id] = trailer_; }
    void set_body(HttpMsgBody* latest_body);

    HttpInfractions* get_infractions(HttpCommon::SourceId);

    void set_pending_size_298(uint32_t size)
    {
        if (!pending_size_report)
            pending_size_report = std::make_unique<HttpPendingSizeReport>();
        pending_size_report->has_298 = true;
        pending_size_report->size_298 = size;
    }
    bool has_pending_size_298() const
    { return pending_size_report and pending_size_report->has_298; }
    uint32_t get_pending_size_298() const { return pending_size_report->size_298; }

    // 298 spans sections, so this returns true to exactly one caller per transaction
    bool claim_size_298_count()
    { const bool first = !counted_298; counted_298 = true; return first; }

    void set_pending_length_299(uint32_t length)
    {
        if (!pending_size_report)
            pending_size_report = std::make_unique<HttpPendingSizeReport>();
        pending_size_report->has_299 = true;
        pending_size_report->length_299 = length;
    }
    bool has_pending_length_299() const
    { return pending_size_report and pending_size_report->has_299; }
    uint32_t get_pending_length_299() const { return pending_size_report->length_299; }

    bool record_first_repeated_header_violation(HttpCommon::SourceId);

    void set_one_hundred_response();
    bool final_response() const
    { return !has_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED); }

    bool should_publish_on_sse_event_boundary() const
    { return has_flag(TransactionFlag::TF_PUBLISH_ON_SSE_EVENT_BOUNDARY); }

    void set_publish_on_sse_event_boundary()
    { set_flag(TransactionFlag::TF_PUBLISH_ON_SSE_EVENT_BOUNDARY); }

    bool should_publish_body(HttpCommon::SourceId source_id) const
    { return has_flag(get_publish_body_flag(source_id)); }

    void set_should_publish_body(HttpCommon::SourceId source_id, bool should_publish)
    {
        if (should_publish)
            set_flag(get_publish_body_flag(source_id));
        else
            clear_flag(get_publish_body_flag(source_id));
    }

    uint64_t get_message_length(const HttpMsgSection* start, HttpCommon::SourceId source_id, bool include_body = true) const;

    void add_body_len(HttpCommon::SourceId source_id, uint64_t len)
    { body_len[source_id] += len; }
    uint64_t get_body_len(HttpCommon::SourceId source_id) const
    { return body_len[source_id]; }
    uint8_t get_info_code() const;
    const Field& get_info_msg() const;
    void add_filename(HttpCommon::SourceId source_id, const char* fname, uint32_t flen,
        const char* ftype, uint32_t tlen);
    void add_filename(HttpCommon::SourceId source_id,
        const std::string& fname, const std::string& ftype);
    const std::string& get_filename(HttpCommon::SourceId source_id) const
    { return filename[source_id]; }
    const std::string& get_content_type(HttpCommon::SourceId source_id) const
    { return content_type[source_id]; }
    bool is_for_httpx() const;
    void clear_section();
    bool is_clear() const { return active_sections == 0; }
    void garbage_collect();
    int64_t get_hx_stream_id() const;

    HttpTransaction* next = nullptr;

private:
#ifdef UNIT_TEST
    friend class HttpUnitTestSetup;
#endif

    HttpTransaction(HttpFlowData*, snort::Flow* const);
    void archive_status(HttpMsgStatus*);
    void publish_end_of_transaction();

    HttpFlowData* const session_data;

    uint64_t active_sections = 0;

    HttpMsgRequest* request = nullptr;
    HttpMsgStatus* status = nullptr;
    HttpMsgHeader* header[2] = { nullptr, nullptr };
    HttpMsgTrailer* trailer[2] = { nullptr, nullptr };
    HttpMsgBody* body_list = nullptr;
    HttpMsgSection* archive_status_list = nullptr;
    HttpInfractions* infractions[2];

    std::unique_ptr<HttpPendingSizeReport> pending_size_report;
    bool counted_298 = false;

    enum class TransactionFlag : uint16_t
    {
        TF_RESPONSE_SEEN = 1 << 0,
        TF_ONE_HUNDRED_RESPONSE = 1 << 1,
        TF_SECOND_RESPONSE_EXPECTED = 1 << 2,

        // This is a form of reference counting that prevents premature/double deletion of a
        // transaction in the fairly rare case where the request and response are received in
        // parallel.
        TF_SHARED_OWNERSHIP = 1 << 3,
        TF_PUBLISH_ON_SSE_EVENT_BOUNDARY = 1 << 4,

        TF_PUBLISH_BODY_CLIENT = 1 << 5,
        TF_PUBLISH_BODY_SERVER = 1 << 6,
        TF_REPEATED_HEADER_VIOLATION_CLIENT = 1 << 7,
        TF_REPEATED_HEADER_VIOLATION_SERVER = 1 << 8,
    };

    static constexpr TransactionFlag get_publish_body_flag(HttpCommon::SourceId source_id)
    {
        return (source_id == HttpCommon::SRC_CLIENT) ?
            TransactionFlag::TF_PUBLISH_BODY_CLIENT :
            TransactionFlag::TF_PUBLISH_BODY_SERVER;
    }

    static constexpr TransactionFlag get_repeated_header_violation_flag(
        HttpCommon::SourceId source_id)
    {
        return (source_id == HttpCommon::SRC_CLIENT) ?
            TransactionFlag::TF_REPEATED_HEADER_VIOLATION_CLIENT :
            TransactionFlag::TF_REPEATED_HEADER_VIOLATION_SERVER;
    }

    static constexpr uint16_t to_mask(TransactionFlag flag)
    { return static_cast<uint16_t>(flag); }

    bool has_flag(TransactionFlag flag) const
    { return (flags & to_mask(flag)) != 0; }

    void set_flag(TransactionFlag flag)
    { flags |= to_mask(flag); }

    void clear_flag(TransactionFlag flag)
    { flags &= static_cast<uint16_t>(~to_mask(flag)); }

    uint16_t flags = 0;

    unsigned pub_id;
    snort::Flow* const flow;

    uint64_t body_len[2] = { 0, 0 };
    std::string filename[2];
    std::string content_type[2];

    static constexpr uint16_t MAX_ATTACHMENT_SIZE = 4096;
    bool capped_attachment[2] = { false, false };

    // Estimates of how much memory http_inspect uses to process a transaction
    static const uint16_t small_things = 400; // minor memory costs not otherwise accounted for
    static const uint16_t transaction_memory_usage_estimate;
};

#endif
