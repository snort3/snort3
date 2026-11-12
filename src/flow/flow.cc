//--------------------------------------------------------------------------
// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.
// Copyright (C) 2013-2013 Sourcefire, Inc.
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

#include "flow.h"

#include "detection/context_switcher.h"
#include "detection/detection_continuation.h"
#include "detection/detection_engine.h"
#include "flow/flow_control.h"
#include "flow/ha.h"
#include "flow/session.h"
#include "framework/data_bus.h"
#include "helpers/bitop.h"
#include "helpers/policy_switcher.h"
#include "managers/inspector_manager.h"
#include "main/analyzer.h"
#include "protocols/packet.h"
#include "stream/stream_log.h"
#include "protocols/tcp.h"
#include "pub_sub/eof_event.h"
#include "pub_sub/intrinsic_event_ids.h"
#include "sfip/sf_ip.h"
#include "time/clock_defs.h"
#include "utils/stats.h"
#include "utils/util.h"

using namespace snort;
extern THREAD_LOCAL class FlowControl* flow_con;

Flow::Flow() = default;

Flow::~Flow()
{
    PolicySwitcher ps(this);
    EofEvent eof_event(this);
    DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FLOW_END, eof_event, this);

    free_flow_data();
    delete session;

    // Leak guard: every add_mem() must be balanced by a sub_mem(). By this point
    // all tracked memory has been released -- free_flow_data() drops flow_data and
    // the stash, delete session drops the session and its reassembly segments --
    // and nothing below is tracked. So mem_bytes must be back at its sizeof(Flow)
    // baseline; anything higher is an add_mem() with no matching sub_mem().
    assert(mem_bytes == sizeof(Flow));

    delete_mpls_layer(mpls_client);
    delete_mpls_layer(mpls_server);
    delete bitop;

    if ( ssn_client )
        ssn_client->rem_ref();

    if ( ssn_server )
        ssn_server->rem_ref();

    if ( clouseau )
        clouseau->rem_ref();

    if ( gadget )
        release_gadget();

    if (assistant_gadget)
        assistant_gadget->rem_ref();

    if ( data )
        clear_data();

    delete ha_state;
    delete ips_cont;
}

void Flow::release_gadget()
{
    Inspector* old_gadget = gadget;

    if ( !old_gadget )
        return;

    gadget = nullptr;
    old_gadget->rem_ref();
    InspectorManager::thread_drain_pending_tterm_if_pending(old_gadget);
}

void Flow::init(PktType type)
{
    pkt_type = type;
    bitop = nullptr;

    if ( HighAvailabilityManager::active() )
    {
        ha_state = new FlowHAState;
        previous_ssn_state = ssn_state;
    }
    assert(!mpls_client);
    assert(!mpls_server);
}

inline void Flow::clean()
{
    delete_mpls_layer(mpls_client);
    mpls_client = nullptr;
    delete_mpls_layer(mpls_server);
    mpls_server = nullptr;
    delete bitop;
    bitop = nullptr;
    filtering_state.clear();

    inspected_packet_count = 0;
    inspection_duration = 0;
}

void Flow::flush(bool do_cleanup)
{
    if ( session )
    {
        DetectionEngine::onload(this);

        if ( !do_cleanup )
            session->clear();

        else if ( Analyzer::get_switcher()->get_context() )
            session->flush();

        else
        {
            DetectionEngine::set_next_packet();
            DetectionEngine de;
            session->flush();
        }
    }

    if ( was_blocked() )
        free_flow_data();
}

void Flow::reset(bool do_cleanup)
{
    if ( session )
    {
        DetectionEngine::onload(this);

        if ( !do_cleanup )
            session->clear();

        else if ( Analyzer::get_switcher()->get_context() )
            session->cleanup();

        else
        {
            DetectionEngine::set_next_packet();
            DetectionEngine de;
            session->cleanup();
        }
    }
}

void Flow::restart(bool dump_flow_data)
{
    DetectionEngine::onload(this);

    if ( dump_flow_data )
        free_flow_data();

    clean();

    flags.svc_event_generated = false;

    const uint32_t prev_session_flags = ssn_state.session_flags;

    ssn_state.ignore_direction = 0;
    ssn_state.session_flags = SSNFLAG_NONE;

    update_uni_candidacy(prev_session_flags);

    session_state = STREAM_STATE_NONE;
    expire_time = 0;
    previous_ssn_state = ssn_state;

    // A restart begins a new logical session on this reusable Flow object.
    // Retained allocations form the new session's starting point; peaks from
    // the previous session must not contaminate its telemetry.
    peak_mem_bytes = mem_bytes;
}

void Flow::restart(Packet& p, bool dump_flow_data)
{
    if ( p.flow != this || !session )
    {
        assert(false);
        return;
    }

    restart(dump_flow_data);

    // A packet-triggered restart begins a new logical session on the existing flow.
    // Replay the complete setup lifecycle so every subscriber can rebuild its state.
    DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FLOW_STATE_SETUP, &p, this);

    if ( flow_state == FlowState::SETUP ||
        (flow_state == FlowState::INSPECT &&
         (!ssn_client || !session->setup_after_restart(&p))) )
        set_state(FlowState::ALLOW);
}

void Flow::clear(bool dump_flow_data)
{
    restart(dump_flow_data);
    set_state(FlowState::SETUP);

    if ( ssn_client )
    {
        ssn_client->rem_ref();
        ssn_client = nullptr;
    }
    if ( ssn_server )
    {
        ssn_server->rem_ref();
        ssn_server = nullptr;
    }
    if ( clouseau )
        clear_clouseau();

    if ( gadget )
        clear_gadget();
}

void Flow::trust()
{
    set_ignore_direction(SSN_DIR_BOTH);
    set_state(Flow::FlowState::ALLOW);
    disable_inspection();
}

// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
uint64_t Flow::fetch_add_inspection_duration()
{
    if (inspected_packet_count != 0)
        return get_inspection_duration();

    auto c = DetectionEngine::get_context();

    if (c and c->packet and c->packet->inspection_started_timestamp)
    {
        auto packet = c->packet;
        const auto timestamp = TO_USECS_FROM_EPOCH(SnortClock::now());

        add_inspection_duration(timestamp - packet->inspection_started_timestamp);
        packet->inspection_started_timestamp = timestamp;
    }

    return get_inspection_duration();
}

void Flow::free_flow_data()
{
    flow_data.clear();
    stash.reset();
    // Destructors may raise inspector events while releasing flow state.
    flags.trigger_inspector_event = false;
}

void Flow::markup_packet_flags(Packet* p)
{
    if ( (ssn_state.session_flags & SSNFLAG_ESTABLISHED) != SSNFLAG_ESTABLISHED )
    {
        if ( (ssn_state.session_flags & (SSNFLAG_SEEN_SERVER|SSNFLAG_SEEN_CLIENT)) !=
            (SSNFLAG_SEEN_SERVER|SSNFLAG_SEEN_CLIENT) )
        {
            p->packet_flags |= PKT_STREAM_UNEST_UNI;
        }
        if ( (ssn_state.session_flags & SSNFLAG_TCP_PSEUDO_EST) == SSNFLAG_TCP_PSEUDO_EST )
        {
            p->packet_flags |= PKT_TCP_PSEUDO_EST;
        }
    }
    else
    {
        p->packet_flags |= PKT_STREAM_EST;

        if ( p->packet_flags & PKT_STREAM_UNEST_UNI )
            p->packet_flags ^= PKT_STREAM_UNEST_UNI;
    }
}

void Flow::set_client_initiate(Packet* p)
{
    if (p->pkth->flags & DAQ_PKT_FLAG_REV_FLOW)
        flags.client_initiated = p->is_from_server();
    // If we are tracking on syn, client initiated follows from client
    else if (p->context->conf->track_on_syn())
        flags.client_initiated = p->is_from_client();
    // If not tracking on SYN and the packet is a SYN-ACK, assume the SYN did not create a
    // session and client initiated follows from server
    else if (p->is_tcp() and p->ptrs.tcph->is_syn_ack())
        flags.client_initiated = p->is_from_server();
    // Otherwise, client initiated follows from client
    else
        flags.client_initiated = p->is_from_client();
}

void Flow::set_direction(Packet* p)
{
    const ip::IpApi* ip_api = &p->ptrs.ip_api;

    // FIXIT-M This does not work properly for NAT "real" v6 addresses on top of v4 packet data
    //  (it will only compare a portion of the address)
    if (ip_api->is_ip4())
    {
        if (ip_api->get_src()->fast_eq4(client_ip))
        {
            if ( p->type() != PktType::TCP and p->type() != PktType::UDP )
                p->packet_flags |= PKT_FROM_CLIENT;

            else if (p->ptrs.sp == client_port)
                p->packet_flags |= PKT_FROM_CLIENT;

            else
                p->packet_flags |= PKT_FROM_SERVER;
        }
        else if (ip_api->get_dst()->fast_eq4(client_ip))
        {
            if ( p->type() != PktType::TCP and p->type() != PktType::UDP )
                p->packet_flags |= PKT_FROM_SERVER;

            else if (p->ptrs.dp == client_port)
                p->packet_flags |= PKT_FROM_SERVER;

            else
                p->packet_flags |= PKT_FROM_CLIENT;
        }
    }
    else /* IS_IP6(p) */
    {
        if (ip_api->get_src()->fast_eq6(client_ip))
        {
            if ( p->type() != PktType::TCP and p->type() != PktType::UDP )
                p->packet_flags |= PKT_FROM_CLIENT;

            else if (p->ptrs.sp == client_port)
                p->packet_flags |= PKT_FROM_CLIENT;

            else
                p->packet_flags |= PKT_FROM_SERVER;
        }
        else if (ip_api->get_dst()->fast_eq6(client_ip))
        {
            if ( p->type() != PktType::TCP and p->type() != PktType::UDP )
                p->packet_flags |= PKT_FROM_SERVER;

            else if (p->ptrs.dp == client_port)
                p->packet_flags |= PKT_FROM_SERVER;

            else
                p->packet_flags |= PKT_FROM_CLIENT;
        }
    }
}

void Flow::set_expire(const Packet* p, uint64_t timeout)
{
    expire_time = (uint64_t)p->pkth->ts.tv_sec + timeout;
}

bool Flow::expired(const Packet* p) const
{
    if ( !expire_time )
        return false;

    if ( (uint64_t)p->pkth->ts.tv_sec > expire_time )
        return true;

    return false;
}

void Flow::set_ttl(Packet* p, bool client)
{
    uint8_t inner_ttl = 0, outer_ttl = 0;

    ip::IpApi outer_ip_api;
    int8_t tmp = 0;
    layer::set_outer_ip_api(p, outer_ip_api, tmp);

    /*
     * If there is only one IP layer, then
     * outer_ip == inner_ip ==> both are true.
     *
     * If there are no IP layers, then
     * outer_ip.is_valid() == inner_ip.is_valid() == false
     */
    if (outer_ip_api.is_ip())
    {
        // FIXIT-L do we want more than just the outermost and innermost ttl()?
        outer_ttl = outer_ip_api.ttl();
        inner_ttl = p->ptrs.ip_api.ttl();
    }

    if ( client )
    {
        outer_client_ttl = outer_ttl;
        inner_client_ttl = inner_ttl;
    }
    else
    {
        outer_server_ttl = outer_ttl;
        inner_server_ttl = inner_ttl;
    }
}

void Flow::set_mpls_layer_per_dir(const Packet* p)
{
    const Layer* mpls_lyr = layer::get_mpls_layer(p);

    if ( !mpls_lyr || !(mpls_lyr->start) )
        return;

    Layer*& mpls_layer = ( p->packet_flags & PKT_FROM_CLIENT ) ? mpls_client : mpls_server;
    if ( !mpls_layer )
    {
        mpls_layer = new Layer;
        mpls_layer->length = mpls_lyr->length;
        mpls_layer->prot_id = mpls_lyr->prot_id;
        mpls_layer->start = new uint8_t[mpls_lyr->length];
        memcpy((void *)mpls_layer->start, mpls_lyr->start, mpls_lyr->length);
    }
}

Layer* Flow::get_mpls_layer_per_dir(bool client)
{
    if ( client )
        return mpls_client;
    else
        return mpls_server;
}

bool Flow::is_pdu_inorder(uint8_t dir) const
{
    return ( (session != nullptr) && session->is_sequenced(dir)
            && (session->missing_in_reassembled(dir) == SSN_MISSING_NONE)
            && !(ssn_state.session_flags & SSNFLAG_MIDSTREAM));
}

bool Flow::is_direction_aborted(bool from_client) const
{
    const uint32_t session_flags = get_session_flags();

    if (from_client)
        return (session_flags & SSNFLAG_ABORT_SERVER);

    return (session_flags & SSNFLAG_ABORT_CLIENT);
}

void Flow::set_service(Packet* pkt, const char* new_service)
{
    service = new_service;
    DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FLOW_SERVICE_CHANGE, pkt);
}

void Flow::swap_roles()
{
    std::swap(flowstats.client_pkts, flowstats.server_pkts);
    std::swap(flowstats.client_bytes, flowstats.server_bytes);
    std::swap(mpls_client, mpls_server);
    std::swap(client_ip, server_ip);
    std::swap(client_intf, server_intf);
    std::swap(client_group, server_group);
    std::swap(client_port, server_port);
    std::swap(inner_client_ttl, inner_server_ttl);
    std::swap(outer_client_ttl, outer_server_ttl);
    flags.client_initiated = !flags.client_initiated;
}

void Flow::set_block_flags(uint32_t drop_flags)
{
    const uint32_t prev_session_flags = ssn_state.session_flags;
    ssn_state.session_flags |= drop_flags;

    update_uni_candidacy(prev_session_flags);
}

void Flow::update_uni_candidacy(uint32_t prev_session_flags)
{
    if ( !key or !flow_con )
        return;

    if ( was_blocked() )
        flow_con->unlink_uni(this);

    else if ( (prev_session_flags & SSNFLAG_BLOCK)
        and (prev_session_flags & SSNFLAG_SEEN_BOTH) != SSNFLAG_SEEN_BOTH
        and !two_way_traffic() )
        flow_con->relink_uni(this);
}

bool Flow::handle_allowlist()
{
    if ( flow_con->get_flow_cache_config().allowlist_cache and !flags.in_allowlist )
    {
        if ( flow_con->move_to_allowlist(this) )
        {
            flow_log("Flow: flow has been moved to allowlist cache\n");
            return true;
        }
    }
    return false;
}
