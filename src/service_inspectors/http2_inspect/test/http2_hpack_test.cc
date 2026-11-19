//--------------------------------------------------------------------------
// Copyright (C) 2024-2026 Cisco and/or its affiliates. All rights reserved.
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

// http2_hpack_test.cc author Jaime Andres Castillo <jaimeaca@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string>
#include <map>
#include <vector>
#include <algorithm>

#include "../../../flow/flow.h"
#include "../../../flow/flow_data.h"
#include "../../../framework/counts.h"
#include "../../http_inspect/http_field.h"
#include "../../http_inspect/http_test_manager.h"

#include "../http2_enum.h"
#include "../http2_flow_data.h"
#include "../http2_hpack.h"
#include "../http2_hpack_cookie_header_buffer.h"
#include "../http2_hpack_dynamic_table.h"
#include "../http2_hpack_int_decode.h"
#include "../http2_module.h"
#include "../http2_request_line.h"
#include "../http2_settings_frame.h"
#include "../http2_status_line.h"


#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>
#include <CppUTestExt/MockSupport.h>


int snort::DetectionEngine::queue_event(unsigned int, unsigned int) { return 0; }
long HttpTestManager::print_amount {};
bool HttpTestManager::print_hex {};

snort::FlowData::~FlowData() = default;
snort::FlowData::FlowData(unsigned int) { }
snort::Flow::Flow() { }
snort::Flow::~Flow() { }
void snort::FlowStash::reset() { }
snort::FlowDataStore::~FlowDataStore() { }
THREAD_LOCAL PegCount Http2Module::peg_counts[Http2Enums::PEG_COUNT__MAX] = { };
uint32_t Http2ConnectionSettings::get_param(uint16_t) { return 42; }
Http2DataCutter::Http2DataCutter(Http2FlowData* _session_data, HttpCommon::SourceId src_id)
    : session_data(_session_data), source_id(src_id) { }
Http2Stream::~Http2Stream() = default;

Http2FlowData::Http2FlowData(snort::Flow* flow_)
    : snort::FlowData(0) , flow(flow_) , hi(nullptr)
    , hpack_decoder {
        Http2HpackDecoder(this, HttpCommon::SRC_CLIENT, events[HttpCommon::SRC_CLIENT], infractions[HttpCommon::SRC_CLIENT]),
        Http2HpackDecoder(this, HttpCommon::SRC_SERVER, events[HttpCommon::SRC_SERVER], infractions[HttpCommon::SRC_SERVER])
    }
    , data_cutter { Http2DataCutter(this, HttpCommon::SRC_CLIENT), Http2DataCutter(this, HttpCommon::SRC_SERVER) }
{ }

Http2FlowData::~Http2FlowData()
{
    delete infractions[0];
    delete infractions[1];

    delete events[0];
    delete events[1];
}


TEST_GROUP(http2_hpack_cookie_header_buffer)
{
    Http2CookieHeaderBuffer cookie_buffer;
    // constant arrays used in several tests
    const std::string cookie_key = "cookie";
    const uint32_t cookie_line_offset = std::string(cookie_key + ": \r\n").length();

    struct TestBuffer
    {
    public:
        TestBuffer(std::string headers_content, uint32_t max_buffer_size)
            : max_buffer_size(max_buffer_size), headers_buffer(new uint8_t[max_buffer_size])
            , headers_buffer_size(headers_content.length())
        {
            std::copy(headers_content.begin(), headers_content.end(), headers_buffer.get());
        }

        uint32_t max_buffer_size = 0;
        std::unique_ptr<uint8_t[]> headers_buffer = nullptr;
        uint32_t headers_buffer_size = 0;
        Http2Infractions infra;
    };

    struct DecodedBuffer
    {
        explicit DecodedBuffer(uint32_t capacity)
            : decoded_header_capacity(capacity), decoded_header_buffer(new uint8_t[capacity])
            {}
        uint32_t decoded_header_capacity = 1024;
        uint32_t decoded_header_length = 0;
        uint32_t bytes_written = 0;
        std::unique_ptr<uint8_t[]> decoded_header_buffer;
        Http2Infractions infra;
    };

    void setup() override
    {
    }
    void teardown() override
    {
    }
};

// Ensure overflow situation get an INF_DECODED_HEADER_BUFF_OUT_OF_SPACE infraction
TEST(http2_hpack_cookie_header_buffer, append_to_header_line_cause_overflow_in_decoded_buffer)
{
    // arrange
    // create buffer, initialize content and set capacity
    TestBuffer buffer("", 5);
    std::string cookie_value = "n=value";
    cookie_buffer.append_value((uint8_t*)cookie_value.c_str(), cookie_value.length());
    // act
    uint32_t bytes_written = 0;
    bool success =cookie_buffer.append_header_in_decoded_headers(
        buffer.headers_buffer.get(), buffer.headers_buffer_size, buffer.max_buffer_size,
        bytes_written, &buffer.infra);
    buffer.headers_buffer_size += bytes_written;
    // assert
    CHECK(bytes_written == 0);
    CHECK(success == false);
    using hi = Http2Enums::Infraction;
    CHECK(buffer.infra & hi::INF_DECODED_HEADER_BUFF_OUT_OF_SPACE);
    std::string expected_headers_value = "";
    std::string headers_value((char*)buffer.headers_buffer.get(), buffer.headers_buffer_size);
    CHECK(headers_value == expected_headers_value);
}

// Ensure cookies can be added to empty decoded buffer and no separator added
TEST(http2_hpack_cookie_header_buffer, append_to_header_line_in_empty_decoded_buffer)
{
    // arrange
    // create buffer, initialize content and set capacity
    TestBuffer buffer("", 1000);
    std::string cookie_value = "n=value";

    cookie_buffer.append_value((uint8_t*)cookie_value.c_str(), cookie_value.length());
    // act
    uint32_t bytes_written = 0;
    cookie_buffer.append_header_in_decoded_headers(
        buffer.headers_buffer.get(), buffer.headers_buffer_size, buffer.max_buffer_size,
        bytes_written, &buffer.infra);
    buffer.headers_buffer_size += bytes_written;
    // assert
    CHECK(bytes_written == cookie_line_offset + cookie_value.length());
    std::string expected_headers_value = "cookie: n=value\r\n";
    std::string headers_value((char*)buffer.headers_buffer.get(), buffer.headers_buffer_size);
    CHECK(headers_value == expected_headers_value);
}

// Ensure cookies can be added to non-empty decoded buffer and no separator added
TEST(http2_hpack_cookie_header_buffer, append_to_header_line_at_end_of_decoded_buffer)
{
    // arrange
    std::string headers_content = "accept: *\r\naccept-language: en-US,en;q=0.9\r\n";
    const uint32_t max_buffer_size = 1000;
    TestBuffer buffer(headers_content, max_buffer_size);
    std::string cookie_value = "n=value";
    cookie_buffer.append_value((uint8_t*)cookie_value.c_str(), cookie_value.length());
    // act
    uint32_t bytes_written = 0;
    cookie_buffer.append_header_in_decoded_headers(
        buffer.headers_buffer.get(), buffer.headers_buffer_size, max_buffer_size,
        bytes_written, &buffer.infra);
    buffer.headers_buffer_size += bytes_written;
    // assert
    CHECK(bytes_written == cookie_line_offset + cookie_value.length());
    std::string expected_headers_value = "accept: *\r\n"
        "accept-language: en-US,en;q=0.9\r\n"
        "cookie: n=value\r\n";
    std::string headers_value((char*)buffer.headers_buffer.get(), buffer.headers_buffer_size);
    CHECK(headers_value == expected_headers_value);
}

// Ensure appended headers are separated by "; ", and the last one a "\r\n"
TEST(http2_hpack_cookie_header_buffer, appending_separators_to_multiple_cookies_one_by_one)
{
    // arrange
    DecodedBuffer buf(1024);
    std::string value1 = "n1=value1";
    std::string value2 = "n2=value2";
    std::string value3 = "n3=value3";
    // act
    cookie_buffer.append_value((uint8_t*)value1.c_str(), value1.length());
    cookie_buffer.append_value((uint8_t*)value2.c_str(), value2.length());
    cookie_buffer.append_value((uint8_t*)value3.c_str(), value3.length());
    cookie_buffer.append_header_in_decoded_headers(buf.decoded_header_buffer.get(),
                                                   buf.decoded_header_length, buf.decoded_header_capacity, buf.bytes_written, &buf.infra);
    // assert
    std::string expected_cookie_header_line = "cookie: n1=value1; n2=value2; n3=value3\r\n";
    std::string cookie_header_line((char*)buf.decoded_header_buffer.get(), buf.bytes_written);
    CHECK(cookie_header_line == expected_cookie_header_line);
}

// Ensure appended headers are separated by "; ", even when finishing in ";"
TEST(http2_hpack_cookie_header_buffer, appending_separators_to_ended_semicolon_and_appending_multiple)
{
    // arrange
    DecodedBuffer buf(1024);
    std::string value = "n=value;";
    std::string valueN = "n1=value1; n2=value2; n3=value3";
    // act
    cookie_buffer.append_value((uint8_t*)value.c_str(), value.length());
    cookie_buffer.append_value((uint8_t*)valueN.c_str(), valueN.length());
    cookie_buffer.append_header_in_decoded_headers(buf.decoded_header_buffer.get(),
                                                   buf.decoded_header_length, buf.decoded_header_capacity, buf.bytes_written, &buf.infra);
    // assert
    std::string expected_cookie_header_line = "cookie: n=value;; n1=value1; n2=value2; n3=value3\r\n";
    std::string cookie_header_line((char*)buf.decoded_header_buffer.get(), buf.bytes_written);
    CHECK(cookie_header_line == expected_cookie_header_line);
}

// Ensure appended headers are separated by "; ", even when finishing in "; "
TEST(http2_hpack_cookie_header_buffer, appending_separators_to_ended_semicolon_space_and_appending_multiple)
{
    // arrange
    DecodedBuffer buf(1024);
    std::string value = "n=value; ";
    std::string valueN = "n1=value1; n2=value2; n3=value3";
    // act
    cookie_buffer.append_value((uint8_t*)value.c_str(), value.length());
    cookie_buffer.append_value((uint8_t*)valueN.c_str(), valueN.length());
    cookie_buffer.append_header_in_decoded_headers(buf.decoded_header_buffer.get(),
                                                   buf.decoded_header_length, buf.decoded_header_capacity, buf.bytes_written, &buf.infra);
    // assert
    std::string expected_cookie_header_line = "cookie: n=value; ; n1=value1; n2=value2; n3=value3\r\n";
    std::string cookie_header_line((char*)buf.decoded_header_buffer.get(), buf.bytes_written);
    CHECK(cookie_header_line == expected_cookie_header_line);
}

TEST_GROUP(http2_hpack_decoder_decode_header_buffers)
{
    Http2EventGen* const events[2] = { new Http2EventGen, new Http2EventGen };
    Http2Infractions* const infractions[2] = { new Http2Infractions, new Http2Infractions };
    Http2HpackDecoder* hpack_decoder;
    Http2StartLine* start_client_line;
    Http2FlowData* session_data = new Http2FlowData(nullptr);

    void setup() override
    {
        hpack_decoder = new Http2HpackDecoder(session_data, HttpCommon::SRC_CLIENT, events[HttpCommon::SRC_CLIENT], infractions[HttpCommon::SRC_CLIENT]);
        start_client_line = new Http2RequestLine(events[0], infractions[0]);
    }
    void teardown() override
    {
        delete session_data;
        delete start_client_line;

        delete hpack_decoder;

        delete infractions[0];
        delete infractions[1];

        delete events[0];
        delete events[1];
    }
};

// Ensure headers with no cookies are kept the same example with pseudoheaders
TEST(http2_hpack_decoder_decode_header_buffers, simple_test_pseudoheaders_no_cookies)
{
    // arrange
    const uint8_t encoded_headers[] = {
        0x82,
        0x84,
        0x41, 0xc, 'w', 'w', 'w', '.', 't', 'e', 's', 't', '.', 'c', 'o', 'm',
        0x86,
        0x53, 0x03, 0x2a, 0x2f, 0x2a,
        0x50, 0x8d, 0x9b, 0xd9, 0xab, 0xfa, 0x52, 0x42, 0xcb, 0x40, 0xd2, 0x5f, 0xa5, 0x23, 0xb3,
        0x51, 0x8b, 0x2d, 0x4b, 0x70, 0xdd, 0xf4, 0x5a, 0xbe, 0xfb, 0x40, 0x05, 0xdf
    };
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "accept: */*\r\n"
        "accept-encoding: gzip, deflate, br\r\n"
        "accept-language: en-US,en;q=0.9\r\n"
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure headers with no cookies are kept the same
TEST(http2_hpack_decoder_decode_header_buffers, simple_header_with_no_cookies)
{
    // arrange
    const uint8_t encoded_headers[] = {
        0x53, 0x01, 0x2a,
    };
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "accept: *\r\n"
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure headers with one cookies are kept the same
TEST(http2_hpack_decoder_decode_header_buffers, header_with_one_cookies)
{
    // arrange
    const uint8_t encoded_headers[] = {
        0x53, 0x01, 0x2a,
        0x60, 0x07, 'n', '=', 'v', 'a', 'l', 'u', 'e',
    };
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "accept: *\r\n"
        "cookie: n=value\r\n"
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure headers with one weird cookie and several semicolon is ok
TEST(http2_hpack_decoder_decode_header_buffers, header_with_one_cookies_and_mutiple_semicolon)
{
    // arrange
    const uint8_t encoded_headers[] = {
        0x53, 0x01, 0x2a,
        0x60, 0x07, 'n', '=', ';', ';', ' ', ';', ' '
    };
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "accept: *\r\n"
        "cookie: n=;; ; \r\n"
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure the location of all cookies are concatenated and cookie header is appended at the end of the headers
TEST(http2_hpack_decoder_decode_header_buffers, header_with_cookies_at_middle_and_clutte_all_appended)
{
    // arrange
    const uint8_t encoded_headers[] = {
        0x60, 0x07, 'n', '=', 'v', 'a', 'l', 'u', 'e',
        0x53, 0x01, 0x2a,
        0x60, 0x09, 'n', '2', '=', 'v', 'a', 'l', 'u', 'e', '2',
        0x60, 0x09, 'n', '3', '=', 'v', 'a', 'l', 'u', 'e', '3',
        0x51, 0x8b, 0x2d, 0x4b, 0x70, 0xdd, 0xf4, 0x5a, 0xbe, 0xfb, 0x40, 0x05, 0xdf,
    };
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "accept: *\r\n"
        "accept-language: en-US,en;q=0.9\r\n"
        "cookie: n=value; n2=value2; n3=value3\r\n"
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Corner case: Ensure empty headers are kept empty
TEST(http2_hpack_decoder_decode_header_buffers, empty_header)
{
    // arrange
    const uint8_t encoded_headers[0] = {};
    const uint32_t encoded_headers_length {sizeof(encoded_headers)/sizeof(const uint8_t)};
    std::string expected_headers_str =
        "\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers((
                                                     const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure that header with cookie 16384 long cookie is processed correctly
TEST(http2_hpack_decoder_decode_header_buffers, header_with_16384_long_cookie)
{
    // arrange
    const uint8_t pre_header[] = {
        0x53, 0x01, 0x2a,
        0x51, 0x8b, 0x2d, 0x4b, 0x70, 0xdd, 0xf4, 0x5a, 0xbe, 0xfb, 0x40, 0x05, 0xdf,
        0x60,                       // 0x60: means cookie header
        0x7f, 0x81, 0x7f,     // the size of the cookie content
    };
    const uint32_t preheader_length = sizeof(pre_header)/sizeof(const uint8_t);
    const uint32_t cookie_value_length = 16384;
    const uint32_t encoded_headers_length {preheader_length + cookie_value_length};
    uint8_t encoded_headers[encoded_headers_length];
    std::copy(std::begin(pre_header), std::end(pre_header), std::begin(encoded_headers));
    encoded_headers[preheader_length] = (const uint8_t)'n';
    encoded_headers[preheader_length+1] = (const uint8_t)'=';
    std::fill(std::begin(encoded_headers)+preheader_length+2, std::end(encoded_headers), (const uint8_t)'.');

    std::string expected_headers_str =
        "accept: *\r\n"
        "accept-language: en-US,en;q=0.9\r\n"
        "cookie: n=";
    expected_headers_str += std::string(cookie_value_length-2, (uint8_t)'.') + "\r\n\r\n";
    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers(
        (const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == true);
    std::string headers_str(http1_header.start(), http1_header.start() + http1_header.length());
    CHECK(expected_headers_str == headers_str);
}

// Ensure that header with cookie 65536 long produces an overflow
TEST(http2_hpack_decoder_decode_header_buffers, header_with_65536_long_cookie_overflow)
{
    // arrange
    const uint8_t pre_header[] = {
        0x53, 0x01, 0x2a,
        0x51, 0x8b, 0x2d, 0x4b, 0x70, 0xdd, 0xf4, 0x5a, 0xbe, 0xfb, 0x40, 0x05, 0xdf,
        0x60,                               // 0x60: means cookie header
        0x7f, 0x81, 0xff, 0x03              // the size of the cookie content
    };
    const uint32_t preheader_length = sizeof(pre_header)/sizeof(const uint8_t);
    const uint32_t cookie_value_length = 65536;
    const uint32_t encoded_headers_length {preheader_length + cookie_value_length};
    uint8_t encoded_headers[encoded_headers_length];
    std::copy(std::begin(pre_header), std::end(pre_header), std::begin(encoded_headers));
    encoded_headers[preheader_length] = (const uint8_t)'n';
    encoded_headers[preheader_length+1] = (const uint8_t)'=';
    std::fill(std::begin(encoded_headers)+preheader_length+2, std::end(encoded_headers), (const uint8_t)'.');

    Field http1_header;
    bool trailers {false};
    // act
    bool success = hpack_decoder->decode_headers(
        (const uint8_t*)encoded_headers, encoded_headers_length, start_client_line, trailers);
    hpack_decoder->set_decoded_headers(http1_header);
    // assert
    CHECK(success == false);
    using hi = Http2Enums::Infraction;
    CHECK(*infractions[HttpCommon::SRC_CLIENT] & hi::INF_DECODED_HEADER_BUFF_OUT_OF_SPACE);
}

// Append an HPACK integer with the given prefix and pattern to a byte vector.
static void append_hpack_int(std::vector<uint8_t>& out, uint64_t value,
    uint8_t prefix_bits, uint8_t head)
{
    const uint8_t limit = (1u << prefix_bits) - 1;
    if (value < limit)
    {
        out.push_back(head | (uint8_t)value);
        return;
    }
    out.push_back(head | limit);
    value -= limit;
    while (value >= 128)
    {
        out.push_back((uint8_t)((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back((uint8_t)value);
}

// Verify discarded indexed pseudo-headers count toward the per-block decode-work budget.
TEST(http2_hpack_decoder_decode_header_buffers,
    indexed_pseudo_header_refs_exceed_octet_budget)
{
    constexpr uint32_t value_len = 4050;
    constexpr uint32_t gross_per_ref = 10 + 2 + value_len + 2;

    const uint32_t num_refs =
        (Http2Enums::MAX_OCTETS / gross_per_ref) + 1;

    // Install a 4092-byte :authority entry in the dynamic table.
    std::vector<uint8_t> setup_block;
    setup_block.reserve(value_len + 8);

    append_hpack_int(setup_block, 1, 6, 0x40);
    append_hpack_int(setup_block, value_len, 7, 0x00);
    setup_block.insert(
        setup_block.end(), value_len, static_cast<uint8_t>('A'));

    const bool setup_success = hpack_decoder->decode_headers(
        setup_block.data(),
        static_cast<uint32_t>(setup_block.size()),
        start_client_line,
        false);

    CHECK_TRUE(setup_success);

    Field setup_headers;
    hpack_decoder->set_decoded_headers(setup_headers);

    // Reference dynamic entry 62 until decoded work exceeds MAX_OCTETS.
    std::vector<uint8_t> attack_block(num_refs, 0xbe);

    const bool attack_success = hpack_decoder->decode_headers(
        attack_block.data(),
        static_cast<uint32_t>(attack_block.size()),
        start_client_line,
        false);

    hpack_decoder->cleanup();

    CHECK_FALSE(attack_success);

    using hi = Http2Enums::Infraction;
    CHECK_TRUE(
        *infractions[HttpCommon::SRC_CLIENT] &
        hi::INF_DECODED_HEADER_BUFF_OUT_OF_SPACE);
}

// Ensure repeated indexed cookie headers are charged against the decoded-work budget.
TEST(http2_hpack_decoder_decode_header_buffers,
    indexed_cookie_refs_exceed_octet_budget)
{
    constexpr uint32_t value_len = 420;
    constexpr uint32_t gross_per_ref = 6 + 2 + value_len + 2;
    const uint32_t num_refs =
        (Http2Enums::MAX_OCTETS / gross_per_ref) + 1;

    std::vector<uint8_t> setup_block;
    setup_block.reserve(value_len + 8);

    // Install a large cookie entry using static name index 32.
    append_hpack_int(setup_block, 32, 6, 0x40);
    append_hpack_int(setup_block, value_len, 7, 0x00);
    setup_block.insert(
        setup_block.end(), value_len, static_cast<uint8_t>('A'));

    const bool setup_success = hpack_decoder->decode_headers(
        setup_block.data(),
        static_cast<uint32_t>(setup_block.size()),
        start_client_line,
        false);

    CHECK_TRUE(setup_success);

    Field setup_headers;
    hpack_decoder->set_decoded_headers(setup_headers);

    // Dynamic index 62 references the installed cookie entry.
    std::vector<uint8_t> attack_block(num_refs, 0xbe);

    const bool attack_success = hpack_decoder->decode_headers(
        attack_block.data(),
        static_cast<uint32_t>(attack_block.size()),
        start_client_line,
        false);

    hpack_decoder->cleanup();

    CHECK_FALSE(attack_success);

    using hi = Http2Enums::Infraction;
    CHECK_TRUE(
        *infractions[HttpCommon::SRC_CLIENT] &
        hi::INF_DECODED_HEADER_BUFF_OUT_OF_SPACE);
}


// Regression for unclamped HPACK dynamic-table sizing from an oversized
// peer-advertised SETTINGS_HEADER_TABLE_SIZE.
TEST_GROUP(http2_hpack_dynamic_table_size)
{
};

// Mirrors the private HpackDynamicTable::MAX_TABLE_SIZE_LIMIT.
static const uint32_t EXPECTED_TABLE_SIZE_CAP = 65536;

TEST(http2_hpack_dynamic_table_size, huge_settings_size_is_clamped)
{
    HpackDynamicTable table;
    table.update_size(0xFFFFFFFF);
    CHECK_EQUAL(EXPECTED_TABLE_SIZE_CAP, table.get_max_size());
}

TEST(http2_hpack_dynamic_table_size, size_at_limit_is_unchanged)
{
    HpackDynamicTable table;
    table.update_size(EXPECTED_TABLE_SIZE_CAP);
    CHECK_EQUAL(EXPECTED_TABLE_SIZE_CAP, table.get_max_size());
}

TEST(http2_hpack_dynamic_table_size, small_size_is_unchanged)
{
    HpackDynamicTable table;
    table.update_size(4096);
    CHECK_EQUAL(4096, table.get_max_size());
}

// Clamping below the current contents must evict entries. Virtual index 62 is
// the newest dynamic entry (HpackIndexTable::STATIC_MAX_INDEX == 61).
TEST(http2_hpack_dynamic_table_size, clamp_down_evicts_entries)
{
    // Each entry costs name.length() + value.length() + 32 per-entry
    // overhead = 100 + 100 + 32 = 232 bytes.
    const uint32_t name_len = 100;
    const uint32_t value_len = 100;
    const uint32_t entry_size = name_len + value_len + 32;
    uint8_t name_buf[name_len];
    uint8_t value_buf[value_len];
    memset(name_buf, 'n', name_len);
    memset(value_buf, 'v', value_len);

    HpackDynamicTable table;
    CHECK(table.add_entry(Field(name_len, name_buf), Field(value_len, value_buf)));
    CHECK(table.add_entry(Field(name_len, name_buf), Field(value_len, value_buf)));

    // Both entries present: newest at 62, oldest at 63.
    CHECK(table.get_entry(62) != nullptr);
    CHECK(table.get_entry(63) != nullptr);

    // Clamp to a size that holds exactly one entry (>= entry_size but <
    // 2 * entry_size). The least-recently-added entry (index 63) is evicted.
    table.update_size(entry_size + 1);
    CHECK_EQUAL(entry_size + 1, table.get_max_size());
    CHECK(table.get_entry(62) != nullptr);
    POINTERS_EQUAL(nullptr, table.get_entry(63));

    // Clamp below a single entry: the whole table is evicted.
    table.update_size(entry_size - 1);
    CHECK_EQUAL(entry_size - 1, table.get_max_size());
    POINTERS_EQUAL(nullptr, table.get_entry(62));
}

static snort::Flow* s_flow = nullptr;
static Http2FlowData* s_session_data = nullptr;
static size_t s_base = 0;
static uint8_t s_buf[200] = {};

static bool add(HpackDynamicTable& table, uint32_t name_len, uint32_t value_len)
{ return table.add_entry(Field(name_len, s_buf), Field(value_len, s_buf)); }

static size_t rfc_size(uint32_t name_len, uint32_t value_len)
{ return name_len + value_len + 32; }

// Each table must be back at the starting usage once it is destroyed.
TEST_GROUP(http2_hpack_dynamic_table_mem)
{
    void setup() override
    {
        s_flow = new snort::Flow;
        s_session_data = new Http2FlowData(s_flow);
        s_base = s_flow->get_mem_usage();
    }

    void teardown() override
    {
        delete s_session_data;
        s_session_data = nullptr;
        CHECK_EQUAL(s_base, s_flow->get_mem_usage());
        delete s_flow;
        s_flow = nullptr;
    }
};

TEST(http2_hpack_dynamic_table_mem, insert_evicts_oldest)
{
    HpackDynamicTable table(s_session_data);
    // 232 + 132 fit in 400; a second 132 evicts the 232
    table.update_size(400);
    CHECK(add(table, 100, 100));
    CHECK_EQUAL(s_base + rfc_size(100, 100), s_flow->get_mem_usage());
    CHECK(add(table, 50, 50));
    CHECK(add(table, 50, 50));
    CHECK_EQUAL(s_base + 2 * rfc_size(50, 50), s_flow->get_mem_usage());
}

TEST(http2_hpack_dynamic_table_mem, update_size_shrinks)
{
    HpackDynamicTable table(s_session_data);
    CHECK(add(table, 100, 100));
    CHECK(add(table, 50, 50));
    CHECK(add(table, 50, 50));
    table.update_size(2 * rfc_size(50, 50));
    CHECK_EQUAL(s_base + 2 * rfc_size(50, 50), s_flow->get_mem_usage());
    table.update_size(rfc_size(50, 50));
    CHECK_EQUAL(s_base + rfc_size(50, 50), s_flow->get_mem_usage());
}

TEST(http2_hpack_dynamic_table_mem, oversize_entry_clears)
{
    HpackDynamicTable table(s_session_data);
    table.update_size(300);
    CHECK(add(table, 100, 100));
    CHECK(add(table, 200, 100));
    CHECK_EQUAL(s_base, s_flow->get_mem_usage());
    CHECK(add(table, 50, 50));
}

// Entries added through the flow data's own decoder are charged to its flow
TEST(http2_hpack_dynamic_table_mem, decoder_charges_flow)
{
    Http2EventGen events;
    Http2Infractions infractions;
    Http2RequestLine start_line(&events, &infractions);
    // literal with incremental indexing: accept: */*
    const uint8_t encoded[] = { 0x53, 0x03, '*', '/', '*' };
    Http2HpackDecoder* decoder = s_session_data->get_hpack_decoder(HttpCommon::SRC_CLIENT);
    CHECK(decoder->decode_headers(encoded, sizeof(encoded), &start_line, false));
    Field decoded;
    decoder->set_decoded_headers(decoded);
    CHECK_EQUAL(s_base + rfc_size(6, 3), s_flow->get_mem_usage());
    delete s_session_data;
    s_session_data = nullptr;
    CHECK_EQUAL(s_base, s_flow->get_mem_usage());
}

TEST_GROUP(http2_status_line_generation)
{
    Http2EventGen events;
    Http2Infractions infractions;
    Http2StatusLine status_line { &events, &infractions };
    Field start_line;

    void set_status(const char* value)
    {
        static const uint8_t name[] = { ':', 's', 't', 'a', 't', 'u', 's' };
        status_line.process_pseudo_header(Field(sizeof(name), name),
            Field(strlen(value), (const uint8_t*)value));
    }
};

TEST(http2_status_line_generation, valid_status)
{
    set_status("200");
    CHECK_TRUE(status_line.generate_start_line(start_line, true, nullptr, nullptr));
    STRCMP_EQUAL("HTTP/1.1 200\r\n",
        std::string((const char*)start_line.start(), start_line.length()).c_str());
    CHECK_FALSE(infractions & Http2Enums::INF_INVALID_PSEUDO_HEADER);
    UNSIGNED_LONGS_EQUAL(0, status_line.get_abort_event_sid());
}

TEST(http2_status_line_generation, lf_in_status)
{
    set_status("2\n00");
    CHECK_FALSE(status_line.generate_start_line(start_line, true, nullptr, nullptr));
    CHECK_TRUE(infractions & Http2Enums::INF_INVALID_PSEUDO_HEADER);
    UNSIGNED_LONGS_EQUAL(Http2Enums::EVENT_INVALID_PSEUDO_HEADER,
        status_line.get_abort_event_sid());
}

TEST(http2_status_line_generation, cr_in_status)
{
    set_status("200\r");
    CHECK_FALSE(status_line.generate_start_line(start_line, true, nullptr, nullptr));
    CHECK_TRUE(infractions & Http2Enums::INF_INVALID_PSEUDO_HEADER);
    UNSIGNED_LONGS_EQUAL(Http2Enums::EVENT_INVALID_PSEUDO_HEADER,
        status_line.get_abort_event_sid());
}

TEST(http2_status_line_generation, missing_status)
{
    CHECK_FALSE(status_line.generate_start_line(start_line, true, nullptr, nullptr));
    UNSIGNED_LONGS_EQUAL(Http2Enums::EVENT_RESPONSE_WITHOUT_STATUS,
        status_line.get_abort_event_sid());
}

TEST(http2_status_line_generation, missing_status_incomplete)
{
    CHECK_FALSE(status_line.generate_start_line(start_line, false, nullptr, nullptr));
    UNSIGNED_LONGS_EQUAL(0, status_line.get_abort_event_sid());
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
