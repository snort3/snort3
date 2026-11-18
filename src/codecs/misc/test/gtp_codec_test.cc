//--------------------------------------------------------------------------
// Copyright (C) 2026-2026 Cisco and/or its affiliates. All rights reserved.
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
// gtp_codec_test.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdlib>
#include <cstring>
#include <memory>

#include "main/thread_config.h"

#include "../cd_gtp.cc"

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

// LCOV_EXCL_START
void show_stats(const PegCount*, const PegInfo*, unsigned, const char*) { }
void show_stats(const PegCount*, const PegInfo*, const std::vector<unsigned>&, const char*, FILE*) { }
// LCOV_EXCL_STOP

namespace snort
{
    bool SnortConfig::tunnel_bypass_enabled(unsigned short) const { return false; }

// LCOV_EXCL_START
    bool TextLog_Print(TextLog* const, const char*, ...) { return false; }
    // cppcheck-suppress functionStatic ; definition of a real Codec member, not a free function
    void Codec::codec_event(const CodecData&, CodecSid) { }

    unsigned get_instance_id() { return 0; }
    unsigned ThreadConfig::get_instance_max() { return 1; }
// LCOV_EXCL_STOP

    // Mirror framework/codec.cc: the encode buffer grows downward from the end.
    Buffer::Buffer(uint8_t* buf, uint32_t size) :
        base(buf + size), end(0), max_len(size), off(0)
    { }

    EncState::EncState(const ip::IpApi& api, EncodeFlags f, IpProtocol pr,
        uint8_t t, uint16_t data_size) :
        ip_api(api), flags(f), dsize(data_size),
        next_ethertype(ProtocolId::ETHERTYPE_NOT_SET), next_proto(pr), ttl(t)
    { }
}

// A heap-backed, exactly-sized packet buffer so ASAN faults on a single
// byte read past the end (the plain build would not).
class ExactPayload
{
public:
    template <size_t N>
    explicit ExactPayload(const uint8_t (&src)[N]) : len(N)
    {
        data = static_cast<uint8_t*>(std::malloc(N));
        CHECK(data);
        // cppcheck-suppress nullPointerOutOfMemory ; CHECK() aborts the test on a null allocation
        std::memcpy(data, src, N);
    }

    ~ExactPayload()
    { std::free(data); }

    const uint8_t* bytes() const { return data; }
    size_t size() const { return len; }

private:
    size_t len = 0;
    uint8_t* data = nullptr;
};

static bool decode_gtp_payload(const ExactPayload& payload, CodecData& codec_data)
{
    GtpCodec codec;
    DecodeData decode_data;
    RawData raw_data(nullptr, payload.bytes(), payload.size());

    return codec.decode(raw_data, codec_data, decode_data);
}

TEST_GROUP(gtp_codec_tests)
{
};

// Regression for cd_gtp OOB read of the inner-IP version byte when a
// well-formed GTP header exactly fills the packet (no inner payload).
TEST(gtp_codec_tests, gtpv1_header_fills_packet_no_inner_read)
{
    // GTP v1, PDU (type 255), version-1 flag bit set, no optional fields,
    // reported length 0 -> header is the whole 8-byte datagram, so there
    // is no inner-IP version byte to read.
    static const uint8_t gtpv1_no_payload[] =
    {
        0x30, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    ExactPayload payload(gtpv1_no_payload);

    CodecData codec_data(nullptr, ProtocolId::GTP);
    CHECK(decode_gtp_payload(payload, codec_data));

    // Header-only: no inner layer, so CODEC_ENCAP_LAYER stays clear while
    // the tunnel is still marked non-IP.
    CHECK((codec_data.codec_flags & CODEC_ENCAP_LAYER) == 0);
    CHECK(codec_data.codec_flags & CODEC_NON_IP_TUNNEL);
}

// A v0 header that exactly fills the packet: the 20-byte v0 header with a
// reported length of 0 is the whole datagram, likewise no inner byte.
TEST(gtp_codec_tests, gtpv0_header_fills_packet_no_inner_read)
{
    static const uint8_t gtpv0_no_payload[] =
    {
        0x10, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    ExactPayload payload(gtpv0_no_payload);

    CodecData codec_data(nullptr, ProtocolId::GTP);
    CHECK(decode_gtp_payload(payload, codec_data));

    CHECK((codec_data.codec_flags & CODEC_ENCAP_LAYER) == 0);
    CHECK(codec_data.codec_flags & CODEC_NON_IP_TUNNEL);
}

//-------------------------------------------------------------------------
// encode / update
//-------------------------------------------------------------------------

// Bytes the inner layers have already been encoded into the buffer when the
// GTP layer is reached (the encoder builds packets inside out).
static const uint32_t INNER_LEN = 40;

static bool encode_gtp_header(const uint8_t* hdr, uint16_t len, Buffer& buf)
{
    ip::IpApi ip_api;
    EncState enc(ip_api, 0, IpProtocol::PROTO_NOT_SET, 0, 0);
    GtpCodec codec;

    return codec.encode(hdr, len, enc, buf, nullptr);
}

TEST_GROUP(gtp_encode_tests)
{
};

// GTPv1 G-PDU header (8 bytes): flags, type, length, TEID.
static const uint8_t gtpv1_hdr[] =
{
    0x30, 0xFF, 0x12, 0x34, 0x00, 0x00, 0x00, 0x01
};

// GTPv0 G-PDU header (20 bytes).
static const uint8_t gtpv0_hdr[] =
{
    0x10, 0xFF, 0x12, 0x34, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
};

static uint16_t gtp_length(const uint8_t* hdr)
{ return static_cast<uint16_t>((hdr[2] << 8) | hdr[3]); }

// A valid GTPv1 header must encode successfully so active responses (reset,
// ICMP unreachable, block page) can be sent for GTP-encapsulated flows.
TEST(gtp_encode_tests, gtpv1_encode_succeeds)
{
    uint8_t storage[256] = { };
    Buffer buf(storage, sizeof(storage));
    CHECK(buf.allocate(INNER_LEN));

    CHECK(encode_gtp_header(gtpv1_hdr, sizeof(gtpv1_hdr), buf));

    UNSIGNED_LONGS_EQUAL(INNER_LEN + sizeof(gtpv1_hdr), buf.size());
    MEMCMP_EQUAL(gtpv1_hdr, buf.data(), 2);
    MEMCMP_EQUAL(gtpv1_hdr + 4, buf.data() + 4, sizeof(gtpv1_hdr) - 4);
    // v1 length excludes the 8-byte mandatory header.
    UNSIGNED_LONGS_EQUAL(INNER_LEN, gtp_length(buf.data()));
}

TEST(gtp_encode_tests, gtpv0_encode_succeeds)
{
    uint8_t storage[256] = { };
    Buffer buf(storage, sizeof(storage));
    CHECK(buf.allocate(INNER_LEN));

    CHECK(encode_gtp_header(gtpv0_hdr, sizeof(gtpv0_hdr), buf));

    UNSIGNED_LONGS_EQUAL(INNER_LEN + sizeof(gtpv0_hdr), buf.size());
    // v0 length excludes the 20-byte header.
    UNSIGNED_LONGS_EQUAL(INNER_LEN, gtp_length(buf.data()));
}

// Unknown GTP version cannot have its length rewritten, so encode fails.
TEST(gtp_encode_tests, unknown_version_encode_fails)
{
    static const uint8_t gtpv2_hdr[] =
    {
        0x50, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    uint8_t storage[256] = { };
    Buffer buf(storage, sizeof(storage));

    CHECK_FALSE(encode_gtp_header(gtpv2_hdr, sizeof(gtpv2_hdr), buf));
}

// When the buffer has no room for the header, encode must fail without
// writing. The storage is heap-backed and exactly sized so a write past its
// end is reported (CppUTest memory checks, or ASAN).
TEST(gtp_encode_tests, no_room_encode_fails_without_write)
{
    const uint32_t room = sizeof(gtpv1_hdr) - 1;
    std::unique_ptr<uint8_t[]> storage(new uint8_t[room]());
    Buffer buf(storage.get(), room);

    CHECK_FALSE(encode_gtp_header(gtpv1_hdr, sizeof(gtpv1_hdr), buf));

    UNSIGNED_LONGS_EQUAL(0, buf.size());
    for ( uint32_t i = 0; i < room; ++i )
        UNSIGNED_LONGS_EQUAL(0, storage[i]);
}

// update() rewrites the length of an already encoded header in place.
TEST(gtp_encode_tests, gtpv1_update_sets_length)
{
    uint8_t pkt[sizeof(gtpv1_hdr)];
    std::memcpy(pkt, gtpv1_hdr, sizeof(pkt));

    ip::IpApi ip_api;
    uint32_t updated_len = INNER_LEN;
    GtpCodec codec;
    codec.update(ip_api, 0, pkt, sizeof(pkt), updated_len);

    UNSIGNED_LONGS_EQUAL(INNER_LEN + sizeof(gtpv1_hdr), updated_len);
    UNSIGNED_LONGS_EQUAL(INNER_LEN, gtp_length(pkt));
}

//-------------------------------------------------------------------------
// main
//-------------------------------------------------------------------------
int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
