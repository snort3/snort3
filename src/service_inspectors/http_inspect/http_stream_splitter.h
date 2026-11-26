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
// http_stream_splitter.h author Tom Peters <thopeter@cisco.com>

#ifndef HTTP_STREAM_SPLITTER_H
#define HTTP_STREAM_SPLITTER_H

#include <zlib.h>

#include "http_common.h"
#include "http_enum.h"
#include "http_flow_data.h"
#include "http_stream_splitter_base.h"
#include "http_test_manager.h"

class HttpInspect;
class HttpCutter;
struct HttpSplitterSnapshot;

namespace snort { class Flow; }

class HttpStreamSplitter : public HttpStreamSplitterBase
{
public:
    HttpStreamSplitter(bool is_client_to_server, HttpInspect* my_inspector_) :
        HttpStreamSplitterBase(is_client_to_server),
        my_inspector(my_inspector_),
        source_id(is_client_to_server ? HttpCommon::SRC_CLIENT : HttpCommon::SRC_SERVER) {}
    Status scan(snort::Packet* pkt, const uint8_t* data, uint32_t length, uint32_t not_used,
        uint32_t* flush_offset) override;
    Status scan(snort::Flow* flow, const uint8_t* data, uint32_t length, uint32_t* flush_offset,
        snort::Packet* pkt = nullptr) override;
    const snort::StreamBuffer reassemble(snort::Flow* flow, unsigned total, unsigned, const
        uint8_t* data, unsigned len, uint32_t flags, unsigned& copied) override;
    bool finish(snort::Flow* flow) override;
    void prep_partial_flush(snort::Flow* flow, uint32_t num_flush) override
    { prep_partial_flush(flow, num_flush, 0, 0, HttpEnums::PF_DETECT); }
    void prep_partial_flush(const snort::Flow* flow, uint32_t num_flush, uint32_t num_excess,
        uint32_t num_head_lines, HttpEnums::PartialFlushType partial_flush_type);
    bool is_paf() override { return true; }
    static StreamSplitter::Status status_value(StreamSplitter::Status ret_val, bool http2 = false);
    static HttpEnums::VersionId get_httpx_version_id(bool for_httpx, const snort::Flow* flow);

    // FIXIT-M should return actual packet buffer size
    unsigned max(snort::Flow*) override { return HttpEnums::MAX_OCTETS; }
    void go_away() override {}

private:
    static uint32_t compute_request_line_length(const HttpCutter* const& cutter,
        const HttpFlowData* session_data, uint32_t section_size, const uint8_t* data,
        uint32_t cut_length);
    static uint32_t scan_to_terminator(const uint8_t* data, uint32_t limit);
    static uint32_t compute_request_size(const HttpFlowData* session_data,
        HttpCommon::SectionType type, uint32_t current_size);
    void prepare_flush(HttpFlowData* session_data, uint32_t* flush_offset, HttpCommon::SectionType
        section_type, uint32_t num_flushed, uint32_t num_excess, int32_t num_head_lines,
        bool is_broken_chunk, uint32_t num_good_chunks, uint32_t octets_seen)
        const;
    void capture_splitter_snapshot(HttpFlowData* session_data, const HttpCutter* cutter,
        HttpEnums::ScanResult cut_result, HttpCommon::SectionType type,
        const snort::Flow* flow, const uint8_t* data, uint32_t cut_length,
        bool capture_300, bool check_299, bool check_298, bool exhausted) const;
    bool crossed_max_request_body_size(const HttpFlowData* session_data, const HttpCutter* cutter,
        uint64_t octets_before) const;
    HttpCutter* get_cutter(HttpCommon::SectionType type, HttpFlowData* session) const;
    void chunk_spray(HttpFlowData* session_data, uint8_t* buffer, const uint8_t* data,
        unsigned length) const;
    void decompress_copy(const uint8_t* src, uint32_t src_size,
        uint8_t* dst, uint32_t& dst_size, const HttpFlowData* const session_data) const;
    StreamSplitter::Status handle_zero_nine(snort::Flow*, HttpFlowData*, const uint8_t* data,
        uint32_t length, uint32_t* flush_offset, HttpCommon::SectionType&, HttpCutter*&);
    StreamSplitter::Status call_cutter(snort::Flow*, HttpFlowData*, const uint8_t* data,
        uint32_t length, uint32_t* flush_offset, HttpCommon::SectionType&);
    StreamSplitter::Status implement_scan(snort::Flow* flow, const uint8_t* data, uint32_t length,
        uint32_t* flush_offset, snort::Packet* pkt, HttpFlowData* session_data);

    HttpInspect* const my_inspector;
    const HttpCommon::SourceId source_id;
};

#endif
