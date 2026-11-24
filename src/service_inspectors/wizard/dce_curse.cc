//--------------------------------------------------------------------------
// Copyright (C) 2023-2026 Cisco and/or its affiliates. All rights reserved.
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
// dce_curses.cc author Maya Dagon <mdagon@cisco.com>
// Refactored from curses.cc

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "dce_curse.h"
#include "curse_book.h"

enum DceRpcPduType
{
    DCERPC_PDU_TYPE__REQUEST = 0,
    DCERPC_PDU_TYPE__PING,
    DCERPC_PDU_TYPE__RESPONSE,
    DCERPC_PDU_TYPE__FAULT,
    DCERPC_PDU_TYPE__WORKING,
    DCERPC_PDU_TYPE__NOCALL,
    DCERPC_PDU_TYPE__REJECT,
    DCERPC_PDU_TYPE__ACK,
    DCERPC_PDU_TYPE__CL_CANCEL,
    DCERPC_PDU_TYPE__FACK,
    DCERPC_PDU_TYPE__CANCEL_ACK,
    DCERPC_PDU_TYPE__BIND,
    DCERPC_PDU_TYPE__BIND_ACK,
    DCERPC_PDU_TYPE__BIND_NACK,
    DCERPC_PDU_TYPE__ALTER_CONTEXT,
    DCERPC_PDU_TYPE__ALTER_CONTEXT_RESP,
    DCERPC_PDU_TYPE__AUTH3,
    DCERPC_PDU_TYPE__SHUTDOWN,
    DCERPC_PDU_TYPE__CO_CANCEL,
    DCERPC_PDU_TYPE__ORPHANED,
    DCERPC_PDU_TYPE__MICROSOFT_PROPRIETARY_OUTLOOK2003_RPC_OVER_HTTP,
    DCERPC_PDU_TYPE__MAX
};

/* Version 4 is for Connectionless
 * Version 5 is for Connection oriented */
enum DceRpcProtoMajorVers
{
    DCERPC_PROTO_MAJOR_VERS__4 = 4,
    DCERPC_PROTO_MAJOR_VERS__5 = 5
};

enum DceRpcProtoMinorVers
{
    DCERPC_PROTO_MINOR_VERS__0 = 0,
    DCERPC_PROTO_MINOR_VERS__1 = 1
};

bool CurseBook::dce_udp_curse(const uint8_t* data, unsigned len, CurseTracker*)
{
    const uint8_t dcerpc_cl_hdr_len = 80;
    const uint8_t cl_flags1_offset = 2;
    const uint8_t cl_drep_offset = 4;
    const uint8_t cl_len_offset = 74;
    const uint8_t cl_frag_num_offset = 76;
    const uint8_t cl_flags1_frag = 0x04;

    if ( len >= dcerpc_cl_hdr_len )
    {
        uint8_t version = data[0];
        uint8_t pdu_type = data[1];
        const uint8_t* drep = data + cl_drep_offset;
        bool little_endian = ((data[4] & 0x10) >> 4) ? true : false;
        uint16_t cl_len;

        // integer and character formats are 0 or 1, floating point 0 to 3, last octet reserved
        if ( (drep[0] & 0xee) or (drep[1] > 3) or drep[2] )
            return false;

        // an unfragmented request or response is fragment 0
        if ( (pdu_type == DCERPC_PDU_TYPE__REQUEST or pdu_type == DCERPC_PDU_TYPE__RESPONSE) and
            !(data[cl_flags1_offset] & cl_flags1_frag) and
            (data[cl_frag_num_offset] or data[cl_frag_num_offset+1]) )
            return false;

#ifdef WORDS_BIGENDIAN
        if ( !little_endian )
#else
        if ( little_endian )
#endif  /* WORDS_BIGENDIAN */
            cl_len = (data[cl_len_offset+1] << 8) | data[cl_len_offset];
        else
            cl_len = (data[cl_len_offset] << 8) | data[cl_len_offset+1];

        if ( (version == DCERPC_PROTO_MAJOR_VERS__4) and
            ((pdu_type == DCERPC_PDU_TYPE__REQUEST) or
            (pdu_type == DCERPC_PDU_TYPE__RESPONSE) or
            (pdu_type == DCERPC_PDU_TYPE__FAULT) or
            (pdu_type == DCERPC_PDU_TYPE__REJECT) or
            (pdu_type == DCERPC_PDU_TYPE__FACK)) and
            ((cl_len != 0) and
            (cl_len + (unsigned)dcerpc_cl_hdr_len) <= len) )
            return true;
    }

    return false;
}

bool CurseBook::dce_tcp_curse(const uint8_t* data, unsigned len, CurseTracker* tracker)
{
    const uint8_t dce_rpc_co_hdr_len = 16;
    DceTracker& dce = tracker->dce;

    uint32_t n = 0;
    while ( n < len )
    {
        switch ( dce.state )
        {
        case DCE_STATE__0: // check major version
            if ( data[n] != DCERPC_PROTO_MAJOR_VERS__5 )
            {
                // go to bad state
                dce.state = DCE_STATE__10;

                return false;
            }

            dce.state = (DCE_State)((int)dce.state + 1);
            break;

        case DCE_STATE__1: // check minor version
            if ( data[n] != DCERPC_PROTO_MINOR_VERS__0 )
            {
                // go to bad state
                dce.state = DCE_STATE__10;

                return false;
            }

            dce.state = (DCE_State)((int)dce.state + 1);
            break;

        case DCE_STATE__2: // pdu_type
        {
            uint8_t pdu_type = data[n];

            if ( (pdu_type != DCERPC_PDU_TYPE__BIND) and
                (pdu_type != DCERPC_PDU_TYPE__BIND_ACK) )
            {
                // go to bad state
                dce.state = DCE_STATE__10;

                return false;
            }

            dce.state = (DCE_State)((int)dce.state + 1);
            break;
        }

        case DCE_STATE__4: //little endian
            dce.helper = (data[n] & 0x10) << 20;
            dce.state = (DCE_State)((int)dce.state + 1);
            break;
        case DCE_STATE__8:
            dce.helper |= data[n];
            dce.state = (DCE_State)((int)dce.state + 1);
            break;
        case DCE_STATE__9:
#ifdef WORDS_BIGENDIAN
            if ( !(dce.helper >> 24) )
#else
            if ( dce.helper >> 24 )
#endif  /* WORDS_BIGENDIAN */
                dce.helper = (data[n] << 8) | (dce.helper & 0XFF);
            else
            {
                dce.helper <<=8;
                dce.helper |= data[n];
            }

            if ( dce.helper >= dce_rpc_co_hdr_len )
                return true;

            dce.state = DCE_STATE__10;
            break;

        case DCE_STATE__10:
            // no match
            return false;
        default:
            dce.state = (DCE_State)((int)dce.state + 1);
            break;
        }

        n++;
    }

    return false;
}

bool CurseBook::dce_smb_curse(const uint8_t* data, unsigned len, CurseTracker* tracker)
{
    const uint32_t dce_smb_id = 0xff534d42;  /* \xffSMB */
    const uint32_t dce_smb2_id = 0xfe534d42;  /* \xfeSMB */
    const uint8_t session_request = 0x81, session_response = 0x82, session_message = 0x00;
    DceTracker& dce = tracker->dce;

    uint32_t n = 0;
    while ( n < len )
    {
        switch ( dce.state )
        {
        case DCE_STATE__0:
            if ( data[n] == session_message )
            {
                dce.state = (DCE_State)((int)dce.state + 2);
                break;
            }

            if ( data[n] == session_request or data[n] == session_response )
            {
                dce.state = (DCE_State)((int)dce.state + 1);

                return false;
            }

            dce.state = DCE_STATE__9;

            return false;

        case DCE_STATE__1:
            if ( data[n] == session_message )
            {
                dce.state = (DCE_State)((int)dce.state + 1);
                break;
            }

            dce.state = DCE_STATE__9;

            return false;

        case DCE_STATE__5:
            dce.helper = data[n];
            dce.state = (DCE_State)((int)dce.state + 1);
            break;

        case DCE_STATE__6:
        case DCE_STATE__7:
            dce.helper <<= 8;
            dce.helper |= data[n];
            dce.state = (DCE_State)((int)dce.state + 1);
            break;

        case DCE_STATE__8:
            dce.helper <<= 8;
            dce.helper |= data[n];

            if ( (dce.helper == dce_smb_id) or (dce.helper == dce_smb2_id) )
                return true;

            dce.state = (DCE_State)((int)dce.state + 1);
            break;

        case DCE_STATE__9:
            // no match
            return false;

        default:
            dce.state = (DCE_State)((int)dce.state + 1);
            break;
        }

        n++;
    }

    return false;
}

#ifdef CATCH_TEST_BUILD

#include <cstring>

#include "catch/catch.hpp"

static const unsigned cl_hdr_len = 80;
static const unsigned cl_pdu_len = 96;

static void build_cl_pdu(uint8_t* pdu, uint8_t pdu_type, uint8_t flags1, bool little_endian,
    uint16_t frag_num)
{
    const uint16_t body_len = cl_pdu_len - cl_hdr_len;
    const unsigned lo = little_endian ? 0 : 1;

    memset(pdu, 0, cl_pdu_len);
    pdu[0] = DCERPC_PROTO_MAJOR_VERS__4;
    pdu[1] = pdu_type;
    pdu[2] = flags1;
    pdu[4] = little_endian ? 0x10 : 0x00;
    pdu[74 + lo] = body_len & 0xff;
    pdu[75 - lo] = body_len >> 8;
    pdu[76 + lo] = frag_num & 0xff;
    pdu[77 - lo] = frag_num >> 8;
}

// WireGuard transport data: type 4, three zero bytes, receiver index, counter, ciphertext;
// the length field is given a value that fits, as in the datagrams that matched
static void build_wireguard_data(uint8_t* msg, const uint8_t* receiver_index)
{
    memset(msg, 0xa5, cl_pdu_len);
    msg[0] = 4;
    memset(msg + 1, 0, 3);
    memcpy(msg + 4, receiver_index, 4);
    memset(msg + 8, 0, 8);
    msg[74] = cl_pdu_len - cl_hdr_len;
    msg[75] = 0;
}

TEST_CASE("dce_udp valid connectionless pdus", "[DceUdpCurse]")
{
    uint8_t pdu[cl_pdu_len];

    SECTION("little endian request")
    {
        build_cl_pdu(pdu, DCERPC_PDU_TYPE__REQUEST, 0x20, true, 0);
        CHECK(true == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("big endian response")
    {
        build_cl_pdu(pdu, DCERPC_PDU_TYPE__RESPONSE, 0x08, false, 0);
        CHECK(true == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("request fragment")
    {
        build_cl_pdu(pdu, DCERPC_PDU_TYPE__REQUEST, 0x04, true, 3);
        CHECK(true == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("fack of a fragment")
    {
        build_cl_pdu(pdu, DCERPC_PDU_TYPE__FACK, 0x00, true, 7);
        CHECK(true == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
}

TEST_CASE("dce_udp invalid connectionless headers", "[DceUdpCurse]")
{
    uint8_t pdu[cl_pdu_len];
    build_cl_pdu(pdu, DCERPC_PDU_TYPE__REQUEST, 0x00, true, 0);

    SECTION("integer format")
    {
        pdu[4] = 0x30;
        CHECK(false == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("character format")
    {
        pdu[4] = 0x12;
        CHECK(false == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("floating point format")
    {
        pdu[5] = 0x04;
        CHECK(false == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("reserved format octet")
    {
        pdu[6] = 0x01;
        CHECK(false == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
    SECTION("fragment number on an unfragmented request")
    {
        pdu[76] = 0x01;
        CHECK(false == CurseBook::dce_udp_curse(pdu, sizeof(pdu), nullptr));
    }
}

// Regression for WireGuard UDP identified as connectionless DCE/RPC
TEST_CASE("dce_udp WireGuard transport data", "[DceUdpCurse]")
{
    uint8_t msg[cl_pdu_len];

    SECTION("random receiver index")
    {
        const uint8_t receiver_index[] = { 0x5a, 0x3c, 0x9e, 0x71 };
        build_wireguard_data(msg, receiver_index);
        CHECK(false == CurseBook::dce_udp_curse(msg, sizeof(msg), nullptr));
    }
    SECTION("receiver index that is also a valid format label")
    {
        const uint8_t receiver_index[] = { 0x10, 0x01, 0x00, 0xc3 };
        build_wireguard_data(msg, receiver_index);
        CHECK(false == CurseBook::dce_udp_curse(msg, sizeof(msg), nullptr));
    }
}

#endif
