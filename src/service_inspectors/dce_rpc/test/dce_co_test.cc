//--------------------------------------------------------------------------
// Copyright (C) 2026 Cisco and/or its affiliates. All rights reserved.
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "../dce_co.h"
#include "../dce_smb.h"
#include "../dce_tcp.h"

#include "detection/detection_engine.h"
#include "main/policy.h"
#include "packet_io/active.h"
#include "packet_io/sfdaq.h"

#include "catch/catch.hpp"

#include <algorithm>
#include <array>
#include <utility>
#include <vector>

using namespace snort;

namespace
{
constexpr uint16_t co_hdr_len = sizeof(DceRpcCoHdr);
constexpr uint16_t co_req_hdr_len = sizeof(DceRpcCoRequest);
constexpr unsigned pdu_count = 4;

Packet test_packet;
DceEndianness test_endianness;
std::vector<uint16_t> detect_sizes;
std::vector<std::pair<unsigned, unsigned>> queued_events;

void make_auth3_pdu(uint8_t* data, uint32_t call_id)
{
    auto* hdr = reinterpret_cast<DceRpcCoHdr*>(data);
    const uint16_t frag_length = co_hdr_len;
    const uint16_t auth_length = 0;

    hdr->pversion.major = DCERPC_PROTO_MAJOR_VERS__5;
    hdr->pversion.minor = DCERPC_PROTO_MINOR_VERS__0;
    hdr->ptype = DCERPC_PDU_TYPE__AUTH3;
    hdr->pfc_flags = DCERPC_CO_PFC_FLAGS__FIRST_FRAG | DCERPC_CO_PFC_FLAGS__LAST_FRAG;
    hdr->packed_drep[0] = DCE2_LITTLE_ENDIAN;
    hdr->packed_drep[1] = 0;
    hdr->packed_drep[2] = 0;
    hdr->packed_drep[3] = 0;
    hdr->frag_length = DceRpcHtons(&frag_length, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    hdr->auth_length = DceRpcHtons(&auth_length, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    hdr->call_id = DceRpcHtonl(&call_id, DCERPC_BO_FLAG__LITTLE_ENDIAN);
}

void make_request_pdu(uint8_t* data, uint16_t auth_length, uint16_t stub_len)
{
    auto* hdr = reinterpret_cast<DceRpcCoHdr*>(data);
    const uint16_t frag_length = (uint16_t)(co_hdr_len + co_req_hdr_len + stub_len);
    const uint32_t call_id = 1;

    hdr->pversion.major = DCERPC_PROTO_MAJOR_VERS__5;
    hdr->pversion.minor = DCERPC_PROTO_MINOR_VERS__0;
    hdr->ptype = DCERPC_PDU_TYPE__REQUEST;
    hdr->pfc_flags = DCERPC_CO_PFC_FLAGS__FIRST_FRAG | DCERPC_CO_PFC_FLAGS__LAST_FRAG;
    hdr->packed_drep[0] = DCE2_LITTLE_ENDIAN;
    hdr->packed_drep[1] = 0;
    hdr->packed_drep[2] = 0;
    hdr->packed_drep[3] = 0;
    hdr->frag_length = DceRpcHtons(&frag_length, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    hdr->auth_length = DceRpcHtons(&auth_length, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    hdr->call_id = DceRpcHtonl(&call_id, DCERPC_BO_FLAG__LITTLE_ENDIAN);

    auto* req = reinterpret_cast<DceRpcCoRequest*>(data + co_hdr_len);
    const uint32_t alloc_hint = stub_len;
    const uint16_t ids = 0;

    req->alloc_hint = DceRpcHtonl(&alloc_hint, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    req->context_id = DceRpcHtons(&ids, DCERPC_BO_FLAG__LITTLE_ENDIAN);
    req->opnum = DceRpcHtons(&ids, DCERPC_BO_FLAG__LITTLE_ENDIAN);
}

void reset_packet(const uint8_t* data, uint16_t dsize)
{
    test_endianness.reset();
    test_packet.data = nullptr;
    test_packet.dsize = 0;
    test_packet.alt_dsize = 0;
    test_packet.packet_flags = 0;
    test_packet.flow = nullptr;
    test_packet.context = nullptr;
    test_packet.pseudo_type = PSEUDO_PKT_MAX;
    test_packet.data = data;
    test_packet.dsize = dsize;
    test_packet.packet_flags = PKT_FROM_CLIENT;
    test_packet.endianness = &test_endianness;
    detect_sizes.clear();
    queued_events.clear();
}

void cleanup_packet()
{
    test_packet.endianness = nullptr;
}
}

THREAD_LOCAL dce2TcpStats dce2_tcp_stats;
THREAD_LOCAL dce2SmbStats dce2_smb_stats;

namespace snort
{
Packet::Packet(bool)
{
}

Packet::~Packet()
{
}

// Linker-only stubs are intentionally unreachable from this unit case.
// LCOV_EXCL_START
void Packet::reset()
{
}
// LCOV_EXCL_STOP

Packet* DetectionEngine::get_current_packet()
{
    return &test_packet;
}

bool DetectionEngine::detect(Packet* p, bool)
{
    detect_sizes.push_back(p->dsize);
    return false;
}

int DetectionEngine::queue_event(unsigned gid, unsigned sid)
{
    queued_events.emplace_back(gid, sid);
    return 0;
}

// LCOV_EXCL_START
SfIpRet SfIp::set(const void*, int)
{
    return SFIP_SUCCESS;
}
// LCOV_EXCL_STOP

void Active::block_session(Packet*, bool) { } // LCOV_EXCL_LINE
void Active::set_drop_reason(const char*) { } // LCOV_EXCL_LINE
bool SFDAQ::forwarding_packet(const DAQ_PktHdr_t*) { return false; } // LCOV_EXCL_LINE
IpsPolicy* get_ips_policy() { return nullptr; } // LCOV_EXCL_LINE
}

DceEndianness::DceEndianness()
{
    reset();
}

void DceEndianness::reset()
{
    hdr_byte_order = DCE2_SENTINEL;
    data_byte_order = DCE2_SENTINEL;
    stub_data_offset = DCE2_SENTINEL;
}

// LCOV_EXCL_START
bool DceEndianness::get_offset_endianness(int32_t, uint8_t&)
{
    return false;
}
// LCOV_EXCL_STOP

void DCE2_Detect(DCE2_SsnData*)
{
    DetectionEngine::detect(&test_packet);
}

// These helpers satisfy dce_co.cc linkage; the packed-PDU test never reaches these paths.
// LCOV_EXCL_START
Packet* DCE2_GetRpkt(Packet*, DCE2_RpktType, const uint8_t*, uint32_t)
{
    return nullptr;
}

uint16_t DCE2_GetRpktMaxData(DCE2_RpktType)
{
    return 0;
}

DCE2_Ret DCE2_AddDataToRpkt(Packet*, const uint8_t*, uint32_t)
{
    return DCE2_RET__ERROR;
}

void DCE2_SmbInitRdata(uint8_t*, int)
{
}

DCE2_Buffer* DCE2_BufferNew(uint32_t, uint32_t)
{
    return nullptr;
}

DCE2_Ret DCE2_BufferAddData(DCE2_Buffer*, const uint8_t*, uint32_t, uint32_t,
    DCE2_BufferMinAddFlag)
{
    return DCE2_RET__ERROR;
}

void DCE2_BufferDestroy(DCE2_Buffer*)
{
}

DCE2_Queue* DCE2_QueueNew(DCE2_QueueDataFree)
{
    return nullptr;
}

DCE2_Ret DCE2_QueueEnqueue(DCE2_Queue*, void*)
{
    return DCE2_RET__ERROR;
}

void* DCE2_QueueDequeue(DCE2_Queue*)
{
    return nullptr;
}

void DCE2_QueueEmpty(DCE2_Queue*)
{
}

void* DCE2_QueueFirst(DCE2_Queue*)
{
    return nullptr;
}

void* DCE2_QueueNext(DCE2_Queue*)
{
    return nullptr;
}

void DCE2_QueueDestroy(DCE2_Queue*)
{
}

void set_smb_reassembled_data(uint8_t*, uint16_t)
{
}

// The tests exercise SMB1 geometry only; return the SMB1-sized region.
unsigned get_smb_cli_mock_hdr_len()
{
    return (unsigned)(sizeof(NbssHdr) + sizeof(SmbNtHdr) + sizeof(SmbWriteAndXReq));
}

void DceExpSsnManager::create_expected_session(const SfIp*, uint16_t, const char*)
{
}
// LCOV_EXCL_STOP

TEST_CASE("DCE CO detects complete packed PDUs with PDU-sized packet view", "[dce_co]")
{
    std::array<uint8_t, co_hdr_len * pdu_count> data = {};

    for (unsigned i = 0; i < pdu_count; ++i)
        make_auth3_pdu(data.data() + (i * co_hdr_len), i + 1);

    dce2TcpProtoConf config = {};
    config.common.common.disable_defrag = true;
    config.common.common.max_frag_len = DCE2_SENTINEL;

    DCE2_SsnData sd = {};
    sd.trans = DCE2_TRANS_TYPE__TCP;
    sd.server_policy = DCE2_POLICY__WINXP;
    sd.client_policy = DCE2_POLICY__WINXP;
    sd.config = &config;

    DCE2_CoTracker cot;
    DCE2_CoInitTracker(&cot);
    reset_packet(data.data(), data.size());

    DCE2_CoProcess(&sd, &cot, data.data(), data.size());

    REQUIRE(detect_sizes.size() == pdu_count); // LCOV_EXCL_BR_LINE
    for (auto dsize : detect_sizes)
        CHECK(dsize == co_hdr_len); // LCOV_EXCL_BR_LINE

    cleanup_packet();
}

TEST_CASE("DCE CO rejects a request whose auth length wraps the 16-bit sum", "[dce_co]")
{
    // Wider than the widest auth pad so a pad byte read from adjacent memory
    // cannot satisfy the second bounds check by itself.
    constexpr uint16_t stub_len = 300;
    constexpr uint16_t pdu_len = (uint16_t)(co_hdr_len + co_req_hdr_len + stub_len);

    // Adding sizeof(DceRpcCoAuthVerifier) to each of these wraps a 16-bit
    // accumulator back to 0..7, which is always less than stub_len.
    const uint16_t auth_lengths[] = { 0xFFF8, 0xFFF9, 0xFFFA, 0xFFFF };

    dce2TcpProtoConf config = {};
    config.common.common.disable_defrag = true;
    config.common.common.max_frag_len = DCE2_SENTINEL;

    for ( uint16_t auth_length : auth_lengths )
    {
        // Sized to the pdu exactly so an over-read leaves the allocation.
        std::vector<uint8_t> data(pdu_len, 0);
        make_request_pdu(data.data(), auth_length, stub_len);

        DCE2_SsnData sd = {};
        sd.trans = DCE2_TRANS_TYPE__TCP;
        sd.server_policy = DCE2_POLICY__WINXP;
        sd.client_policy = DCE2_POLICY__WINXP;
        sd.config = &config;

        // A request pdu is only decoded when a context id is already known.
        DCE2_CoCtxIdMap ctx_ids = { { 0, nullptr } };
        DCE2_CoTracker cot;
        DCE2_CoInitTracker(&cot);
        cot.ctx_ids = &ctx_ids;

        reset_packet(data.data(), pdu_len);

        DCE2_CoProcess(&sd, &cot, data.data(), pdu_len);

        const std::pair<unsigned, unsigned> bogus_auth_len
            { GID_DCE2, DCE2_CO_REM_FRAG_LEN_LT_SIZE };
        CHECK(std::count(queued_events.begin(), queued_events.end(),
            bogus_auth_len) == 1); // LCOV_EXCL_BR_LINE

        cot.ctx_ids = nullptr;
        cleanup_packet();
    }
}
