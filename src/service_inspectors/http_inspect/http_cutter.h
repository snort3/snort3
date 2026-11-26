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
// http_cutter.h author Tom Peters <thopeter@cisco.com>

#ifndef HTTP_CUTTER_H
#define HTTP_CUTTER_H

#include <cassert>
#include <optional>

#include "http_common.h"
#include "http_enum.h"
#include "http_event.h"
#include "http_module.h"

class HttpFlowData;

//-------------------------------------------------------------------------
// HttpCutter class and subclasses
//-------------------------------------------------------------------------

class HttpCutter
{
public:
    virtual ~HttpCutter() = default;
    virtual HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events, uint32_t flow_target, bool stretch,
        HttpCommon::HXBodyState state) = 0;
    uint32_t get_num_flush() const { return num_flush; }
    uint32_t get_octets_seen() const { return octets_seen; }
    uint32_t get_num_excess() const { return num_crlf; }
    virtual uint32_t get_num_head_lines() const { return 0; }
    virtual bool get_is_broken_chunk() const { return false; }
    virtual uint32_t get_num_good_chunks() const { return 0; }
    virtual uint64_t get_body_octets() const { return 0; }
    virtual void soft_reset() {}
    virtual bool queued_request_line_not_valid() const { return false; }
    virtual HttpEnums::RequestLineInvalidReasonCode get_request_line_invalid_reason() const
    { return HttpEnums::RequestLineInvalidReasonCode::NONE; }
    // Currently only HttpStartCutter subclasses return SCAN_ABORT.
    // Zero means no recorded notification cause; the selector ignores it.
    virtual uint32_t get_abort_event_sid() const { return 0; }

protected:
    // number of octets processed by previous cut() calls that returned NOT_FOUND
    uint32_t octets_seen = 0;
    uint32_t num_crlf = 0;
    uint32_t num_flush = 0;
};

class HttpStartCutter : public HttpCutter
{
public:
    HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events, uint32_t, bool, HttpCommon::HXBodyState) override;
    uint32_t get_abort_event_sid() const override { return abort_event_sid; }

protected:
    enum ValidationResult { V_GOOD, V_BAD, V_TBD };
    bool validated = false;

    bool find_eol(uint8_t octet, uint32_t ind, HttpInfractions* infractions, HttpEventGen* events);

    virtual void create_event_request_line_not_valid(HttpEventGen*,
        HttpEnums::RequestLineInvalidReasonCode) {}
    virtual void mark_method_not_present(HttpInfractions*, HttpEventGen*) {}

    void create_abort_event(HttpEventGen* events, uint32_t sid)
    {
        // Preserve the cause even when the built-in is suppressed.
        abort_event_sid = sid;
        events->create_event(sid);
    }

private:
    uint32_t abort_event_sid = 0;
    static const int MAX_LEADING_WHITESPACE = 20;
    virtual ValidationResult validate(uint8_t octet, HttpInfractions*, HttpEventGen*) = 0;
};

class HttpRequestCutter : public HttpStartCutter
{
public:
    bool queued_request_line_not_valid() const override { return detected_300; }
    HttpEnums::RequestLineInvalidReasonCode get_request_line_invalid_reason() const override
    { return request_line_invalid_reason; }

private:
    uint32_t octets_checked = 0;
    bool check_h2 = true;
    ValidationResult validate(uint8_t octet, HttpInfractions*, HttpEventGen*) override;

    void create_event_request_line_not_valid(HttpEventGen* events,
        HttpEnums::RequestLineInvalidReasonCode reason) override;
    void mark_method_not_present(HttpInfractions* infractions, HttpEventGen* events) override;

    bool detected_300 = false;
    HttpEnums::RequestLineInvalidReasonCode request_line_invalid_reason =
        HttpEnums::RequestLineInvalidReasonCode::NONE;
};

class HttpStatusCutter : public HttpStartCutter
{
private:
    uint32_t octets_checked = 0;
    ValidationResult validate(uint8_t octet, HttpInfractions*, HttpEventGen*) override;
};

class HttpZeroNineCutter : public HttpStartCutter
{
public:
    HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events, uint32_t, bool, HttpCommon::HXBodyState) override;
    static const int match_size = 5;
    static uint8_t match[match_size];

private:
    uint32_t octets_checked = 0;
    ValidationResult validate(uint8_t octet, HttpInfractions*, HttpEventGen*) override;
};

class HttpHeaderCutter : public HttpCutter
{
public:
    HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events, uint32_t, bool, HttpCommon::HXBodyState) override;
    uint32_t get_num_head_lines() const override { return num_head_lines; }

private:
    enum LineEndState { ZERO, HALF, ONE, THREEHALF };
    LineEndState state = ONE;
    uint32_t num_head_lines = 0;
};

class HttpBodyCutter : public HttpCutter
{
public:
    using Buffer = std::pair<const uint8_t*, uint32_t>;

    HttpBodyCutter(bool accelerated_blocking_, ScriptFinder* finder,
        HttpFlowData* const session_data, HttpCommon::SourceId source_id);
    void soft_reset() override { octets_seen = 0; }
    // decoded octets, as msg_text will hold them
    uint64_t get_body_octets() const override { return body_octets; }

private:
    struct FlushContext
    {
        enum Decision : uint8_t
        {
            ACCELERATE,
            PUBLISH,
            NONE,
        };

        uint32_t consumed = 0;
        Decision decision = NONE;

        bool is_none() const { return decision == NONE; }
        bool is_publish() const { return decision == PUBLISH; }
        bool is_accelerate() const { return decision == ACCELERATE; }
    };

    struct DecompressOutput
    {
        std::optional<Buffer> decompressed;
        uint32_t consumed = 0;
    };

protected:
    FlushContext analyze_body(const uint8_t* data, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events);
    DecompressOutput decompress(const uint8_t* src, uint32_t src_size,
        HttpInfractions* infractions, HttpEventGen* events);

    const bool accelerated_blocking;
private:
    enum SseState : uint8_t
    {
        SSE_DISABLED,
        SSE_START,
        SSE_DATA_LINE,
        SSE_CR_DATA_LINE,
        SSE_EMPTY_LINE,
        SSE_CR_EMPTY_LINE,
    };

    FlushContext dangerous(const DecompressOutput& decompress_output);
    bool find_partial(const uint8_t*, uint32_t, bool);
    bool has_sse_boundary(const uint8_t* data, uint32_t length);

    uint8_t partial_match = 0;
    uint8_t string_length = 0;
    SseState sse_state = SSE_DISABLED;
    ScriptFinder* const finder;
    const uint8_t* match_string = nullptr;
    const uint8_t* match_string_upper = nullptr;
    HttpFlowData* const session_data;
    const HttpCommon::SourceId source_id;
    uint64_t body_octets = 0;
};

class HttpBodyClCutter : public HttpBodyCutter
{
public:
    HttpBodyClCutter(int64_t expected_length, bool accelerated_blocking_, ScriptFinder* finder,
        HttpFlowData* const session_data, HttpCommon::SourceId source_id)
        : HttpBodyCutter(accelerated_blocking_, finder, session_data, source_id)
        , remaining(expected_length)
    { assert(remaining > 0); }

    HttpEnums::ScanResult cut(const uint8_t*, uint32_t length, HttpInfractions*, HttpEventGen*,
        uint32_t flow_target, bool stretch, HttpCommon::HXBodyState) override;

private:
    int64_t remaining;
};

class HttpBodyOldCutter : public HttpBodyCutter
{
public:
    HttpBodyOldCutter(bool accelerated_blocking_, ScriptFinder* finder,
        HttpFlowData* const session_data, HttpCommon::SourceId source_id)
        : HttpBodyCutter(accelerated_blocking_, finder, session_data, source_id)
    { }
    HttpEnums::ScanResult cut(const uint8_t*, uint32_t, HttpInfractions*, HttpEventGen*,
        uint32_t flow_target, bool stretch, HttpCommon::HXBodyState) override;
};

class HttpBodyChunkCutter : public HttpBodyCutter
{
public:
    HttpBodyChunkCutter(int64_t maximum_chunk_length_, bool accelerated_blocking_, ScriptFinder* finder,
        HttpFlowData* const session_data, HttpCommon::SourceId source_id)
        : HttpBodyCutter(accelerated_blocking_, finder, session_data, source_id)
        , maximum_chunk_length(maximum_chunk_length_)
    { }

    HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length,
        HttpInfractions* infractions, HttpEventGen* events, uint32_t flow_target, bool stretch,
        HttpCommon::HXBodyState) override;
    bool get_is_broken_chunk() const override { return curr_state == HttpEnums::CHUNK_BAD; }
    uint32_t get_num_good_chunks() const override { return num_good_chunks; }
    void soft_reset() override { num_good_chunks = 0; HttpBodyCutter::soft_reset(); }

private:
    void transition_to_chunk_bad(bool& accelerate_this_packet);

    const int64_t maximum_chunk_length;

    uint32_t data_seen = 0;
    HttpEnums::ChunkState curr_state = HttpEnums::CHUNK_NEWLINES;
    uint32_t expected = 0;
    uint32_t num_leading_ws = 0;
    uint32_t num_zeros = 0;
    uint32_t digits_seen = 0;
    uint32_t num_good_chunks = 0;  // that end in the current section
    bool zero_chunk = true;
};

class HttpBodyHXCutter : public HttpBodyCutter
{
public:
    HttpBodyHXCutter(int64_t expected_length, bool accelerated_blocking_, ScriptFinder* finder,
        HttpFlowData* const session_data, HttpCommon::SourceId source_id)
        : HttpBodyCutter(accelerated_blocking_, finder, session_data, source_id)
        , expected_body_length(expected_length)
    { }
    HttpEnums::ScanResult cut(const uint8_t* buffer, uint32_t length, HttpInfractions*,
        HttpEventGen*, uint32_t flow_target, bool stretch, HttpCommon::HXBodyState state) override;
private:
    int64_t expected_body_length;
    uint32_t total_octets_scanned = 0;
};

#endif
