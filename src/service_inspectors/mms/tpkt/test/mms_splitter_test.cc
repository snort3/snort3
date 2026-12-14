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
// mms_splitter_test.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "../../mms_splitter.h"
#include "../../util_tpkt.h"
#include "../cotp_decode.h"
#include "../osi_acse_decode.h"
#include "../osi_pres_decode.h"
#include "../osi_session_decode.h"
#include "../tpkt_decode.h"

#include <algorithm>

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

using namespace snort;

TpktAppliSearchStateType tpkt_internal_search_from_tpkt_layer(Cursor*)
{ return TPKT_APPLI_SEARCH_STATE__EXIT; }

TpktAppliSearchStateType tpkt_internal_search_from_cotp_layer(Cursor*)
{ return TPKT_APPLI_SEARCH_STATE__EXIT; }

TpktAppliSearchStateType tpkt_internal_search_from_osi_session_layer(Cursor*, bool)
{ return TPKT_APPLI_SEARCH_STATE__EXIT; }

TpktAppliSearchStateType tpkt_internal_search_from_osi_pres_layer(Cursor*)
{ return TPKT_APPLI_SEARCH_STATE__EXIT; }

TpktAppliSearchStateType tpkt_internal_search_from_osi_acse_layer(Cursor*)
{ return TPKT_APPLI_SEARCH_STATE__EXIT; }

unsigned MmsFlowData::inspector_id = 1;
MmsFlowData::MmsFlowData() : FlowData(inspector_id) { }
MmsFlowData::~MmsFlowData() = default;
THREAD_LOCAL MmsStats mms_stats;

// cppcheck-suppress constParameterPointer ; defines the non-const declaration in cursor.h
Cursor::Cursor(Packet* p)
{ set("pkt_data", p->data, p->dsize); }

namespace snort
{
Packet::Packet(bool) { }
Packet::~Packet() = default;

const StreamBuffer StreamSplitter::reassemble(Flow*, unsigned, unsigned,
    const uint8_t*, unsigned, uint32_t, unsigned&) { return { nullptr, 0 }; }
unsigned StreamSplitter::max(Flow*) { return 0; }

FlowData::FlowData(unsigned id) : id(id) { }
FlowData::~FlowData() = default;
unsigned FlowData::create_flow_data_id() { return 0; }

Flow::Flow() { }
Flow::~Flow() { }
void FlowStash::reset() { container.clear(); }

FlowDataStore::~FlowDataStore()
{
    for ( const FlowData* fd : flow_data )
        delete fd;
}

void FlowDataStore::set(FlowData* fd)
{ flow_data.push_back(fd); }

FlowData* FlowDataStore::get(unsigned id) const
{
    const auto it = std::find_if(flow_data.cbegin(), flow_data.cend(),
        [id](const FlowData* fd) { return fd->get_id() == id; });
    return it == flow_data.cend() ? nullptr : *it;
}

void FlowDataStore::erase(unsigned id)
{
    const auto it = std::find_if(flow_data.cbegin(), flow_data.cend(),
        [id](const FlowData* fd) { return fd->get_id() == id; });
    if ( it != flow_data.cend() )
    {
        delete *it;
        flow_data.erase(it);
    }
}
}

// a flow whose two splitters share the TPKT flow data, and a packet from each side
struct SplitterFlow
{
    Flow flow;
    Packet client_packet { false };
    Packet server_packet { false };

    SplitterFlow()
    {
        client_packet.flow = server_packet.flow = &flow;
        client_packet.packet_flags = PKT_FROM_CLIENT;
        server_packet.packet_flags = PKT_FROM_SERVER;
    }

    const TpktSessionData& tpkt_session() const
    {
        const FlowData* fd = flow.get_flow_data(TpktFlowData::inspector_id);
        CHECK(fd);
        return static_cast<const TpktFlowData*>(fd)->ssn_data;
    }
};

// Regression for a splitter that took the data direction from the scan packet
TEST_GROUP(mms_splitter_direction)
{
};

TEST(mms_splitter_direction, each_side_buffers_only_its_own_data)
{
    SplitterFlow sf;
    MmsSplitter c2s(true);
    MmsSplitter s2c(false);
    // a partial TPKT header from each side
    const uint8_t server_part[] = { 0x03, 0x00 };
    const uint8_t client_part[] = { 0x03 };
    uint32_t fp = 0;

    StreamSplitter::Status result = s2c.scan(&sf.server_packet, server_part, sizeof(server_part),
        0, &fp);
    CHECK_EQUAL(StreamSplitter::SEARCH, result);

    // the client's data, scanned on the server's packet as an ack in IDS mode is
    result = c2s.scan(&sf.server_packet, client_part, sizeof(client_part), 0, &fp);
    CHECK_EQUAL(StreamSplitter::SEARCH, result);

    const TpktSessionData& ssn = sf.tpkt_session();
    CHECK_EQUAL(sizeof(server_part), ssn.server_packet_len);
    MEMCMP_EQUAL(server_part, ssn.server_packet_data, sizeof(server_part));
    CHECK_EQUAL(sizeof(client_part), ssn.client_packet_len);
    MEMCMP_EQUAL(client_part, ssn.client_packet_data, sizeof(client_part));
}

TEST(mms_splitter_direction, server_data_on_a_client_packet_uses_the_server_buffer)
{
    SplitterFlow sf;
    MmsSplitter s2c(false);
    const uint8_t server_part[] = { 0x03, 0x00 };
    uint32_t fp = 0;

    const StreamSplitter::Status result = s2c.scan(&sf.client_packet, server_part,
        sizeof(server_part), 0, &fp);
    CHECK_EQUAL(StreamSplitter::SEARCH, result);

    const TpktSessionData& ssn = sf.tpkt_session();
    CHECK_EQUAL(sizeof(server_part), ssn.server_packet_len);
    CHECK_EQUAL(0u, ssn.client_packet_len);
}

// Regression for a reported TPKT length that was checked against the whole
// buffer instead of the data left at the cursor
TEST_GROUP(mms_splitter_offsets)
{
};

TEST(mms_splitter_offsets, tpkt_length_cannot_push_the_next_offset_past_the_data)
{
    SplitterFlow sf;
    MmsSplitter c2s(true);
    uint32_t fp = 0;

    // a TPKT header reporting a length that covers every byte scanned so far
    const uint8_t first[] =
    {
        0x03, 0x00, 0x00, 0x0c, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    CHECK_EQUAL(StreamSplitter::SEARCH,
        c2s.scan(&sf.client_packet, first, sizeof(first), 0, &fp));
    CHECK_EQUAL(sizeof(first), sf.tpkt_session().client_start_offset);

    // a second header, again reporting a length that covers everything buffered,
    // this time from an offset part way into the buffer
    const uint8_t second[] =
    {
        0x03, 0x00, 0x00, 0x18, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    CHECK_EQUAL(StreamSplitter::SEARCH,
        c2s.scan(&sf.client_packet, second, sizeof(second), 0, &fp));

    const TpktSessionData& ssn = sf.tpkt_session();
    CHECK_EQUAL(sizeof(first) + sizeof(second), ssn.client_packet_len);
    // the offset the next scan starts from has to stay within the buffered data
    CHECK(ssn.client_start_offset <= ssn.client_packet_len);
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
