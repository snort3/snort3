//--------------------------------------------------------------------------
// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.
// Copyright (C) 2005-2013 Sourcefire, Inc.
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

// appid_session.cc author Sourcefire Inc.

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "appid_session.h"

#include <cstring>

#include "detection/detection_timeline.h"
#include "flow/flow_stash.h"
#include "flow/stream_flow.h"
#include "main/snort_config.h"
#include "packet_io/packet_tracer.h"
#include "managers/inspector_manager.h"
#include "profiler/profiler.h"
#include "protocols/packet.h"
#include "protocols/tcp.h"
#include "pub_sub/appid_events.h"
#include "pub_sub/shadowtraffic_aggregator.h"
#include "stream/stream.h"
#include "target_based/snort_protocols.h"
#include "time/packet_time.h"
#include "trace/trace.h"

#include "app_info_table.h"
#include "appid_config.h"
#include "appid_debug.h"
#include "appid_dns_session.h"
#include "appid_http_session.h"
#include "appid_inspector.h"
#include "appid_session_api.h"
#include "appid_stats.h"
#include "lua_detector_api.h"
#include "service_plugins/service_ssl.h"
#include "tp_lib_handler.h"

using namespace snort;

unsigned AppIdSession::inspector_id = 0;
std::mutex AppIdSession::inferred_svcs_lock;
uint16_t AppIdSession::inferred_svcs_ver = 0;

const uint8_t* service_strstr(const uint8_t* haystack, unsigned haystack_len,
    const uint8_t* needle, unsigned needle_len)
{
    const uint8_t* h_end = haystack + haystack_len;

    for (const uint8_t* p = haystack; h_end-p >= (int)needle_len; p++)
    {
        if (memcmp(p, needle, needle_len) == 0)
        {
            return p;
        }
    }

    return nullptr;
}

static inline bool is_special_session_monitored(const Packet* p)
{
    if (p->is_ip4())
    {
        if (p->is_udp() and ((p->ptrs.sp == 68 and p->ptrs.dp == 67)
            or (p->ptrs.sp == 67 and  p->ptrs.dp == 68)))
        {
            return true;
        }
    }
    return false;
}

static void is_session_monitored(uint64_t& flow_flags, const Packet* p,
    AppIdInspector& inspector)
{

    DiscoveryFilter* filter = inspector.get_ctxt().get_discovery_filter();
    if (filter and filter->is_app_monitored(p))
    {
        flow_flags |= APPID_SESSION_DISCOVER_APP;
        flow_flags |= APPID_SESSION_DISCOVER_USER;
        if (is_special_session_monitored(p))
            flow_flags |= APPID_SESSION_SPECIAL_MONITORED;
    }
    else if (!filter)
        flow_flags |= (APPID_SESSION_SPECIAL_MONITORED | APPID_SESSION_DISCOVER_USER |
            APPID_SESSION_DISCOVER_APP);

}

AppIdSession* AppIdSession::allocate_session(const Packet* p, IpProtocol proto,
    AppidSessionDirection direction, AppIdInspector& inspector, OdpContext& odp_context)
{
    uint16_t port = 0;

    const SfIp* ip = (direction == APP_ID_FROM_INITIATOR)
        ? p->ptrs.ip_api.get_src() : p->ptrs.ip_api.get_dst();
    if ((proto == IpProtocol::TCP or proto == IpProtocol::UDP) and
        (p->ptrs.sp != p->ptrs.dp))
        port = (direction == APP_ID_FROM_INITIATOR) ? p->ptrs.sp : p->ptrs.dp;

    AppIdSession* asd = new AppIdSession(proto, ip, port, inspector, odp_context,
        p->pkth->address_space_id
#ifndef DISABLE_TENANT_ID
        ,p->pkth->tenant_id
#endif
        );
    is_session_monitored(asd->flags, p, inspector);
    asd->flow = p->flow;
    asd->set_flow(p->flow);
    asd->stats.first_packet_second = p->pkth->ts.tv_sec;
    asd->snort_protocol_id = asd->config.snort_proto_ids[PROTO_INDEX_UNSYNCHRONIZED];

    if (!p->flow)
        APPID_LOG(CURRENT_PACKET, TRACE_ERROR_LEVEL,"flow is null, allocated appid session:%p\n", asd);
    else
        p->flow->set_flow_data(asd);
    return asd;
}

AppIdSession::AppIdSession(IpProtocol proto, const SfIp* ip, uint16_t port,
    AppIdInspector& inspector, OdpContext& odp_ctxt, uint32_t asid
#ifndef DISABLE_TENANT_ID
    ,uint32_t tenant_id
#endif
    ) :
        FlowData(inspector_id),
        inspector(inspector),
        config(inspector.get_ctxt().config),
#ifndef DISABLE_TENANT_ID
        tenant_id(tenant_id),
#endif
        asid(asid),
        protocol(proto),
        initiator_port(port),
        api(*(new AppIdSessionApi(this, *ip))), odp_ctxt(odp_ctxt),
        tp_appid_ctxt(pkt_thread_tp_appid_ctxt),
        odp_ctxt_version(odp_ctxt.get_version())
{
    inspector.add_ref();
    appid_stats.total_sessions++;
}

AppIdSession::~AppIdSession()
{
     // Skip sessions using old odp context after reload detectors for appid cpu profiling
    if ((pkt_thread_odp_ctxt->get_version() == api.asd->get_odp_ctxt_version()) and api.asd->get_odp_ctxt().is_appid_cpu_profiler_running())
    {
        api.asd->get_odp_ctxt().get_appid_cpu_profiler_mgr().check_appid_cpu_profiler_table_entry(api.asd, api.get_service_app_id(), api.get_client_app_id(), api.get_payload_app_id(), api.get_misc_app_id());
    }

    if (!in_expected_cache)
    {
        if (config.log_stats)
        {
            AppIdStatistics::stats_manager_lock.lock();
            if (AppIdStatistics::get_stats_manager() != nullptr)
            {
                AppIdStatistics::get_stats_manager()->update(*this);
            }
            AppIdStatistics::stats_manager_lock.unlock();
        }

        // fail any service detection that is in process for this flow
        if (!get_session_flags(APPID_SESSION_SERVICE_DETECTED |
            APPID_SESSION_UDP_REVERSED | APPID_SESSION_MID |
            APPID_SESSION_OOO) and flow)
        {
            const SfIp& svc_ip = api.service.get_service_ip();
            ServiceDiscoveryState* sds =
                AppIdServiceState::get(&svc_ip, protocol, api.service.get_service_port(),
                    api.service.get_service_group(), asid, is_decrypted());
            if (sds)
            {
                if (flow->server_ip.fast_eq6(svc_ip))
                    sds->set_service_id_failed(*this, &flow->client_ip,
                        STATE_ID_INCONCLUSIVE_SERVICE_WEIGHT);
                else
                    sds->set_service_id_failed(*this, &flow->server_ip,
                        STATE_ID_INCONCLUSIVE_SERVICE_WEIGHT);
            }
        }
    }

    if (tpsession)
    {
        if (need_to_delete_tp_conn(pkt_thread_tp_appid_ctxt))
            tpsession->delete_with_ctxt();
        else
            delete tpsession;
    }

    delete tsession;
    tsession = nullptr;
    free_flow_data();
    service_candidates.clear();
    client_candidates.clear();

    // The API can move into FlowStash and outlive this object. Reconcile its
    // tracked children while the AppIdSession still has a valid Flow, then
    // detach the API from this soon-to-be-deleted session.
    if (flow)
        flow->sub_mem(api.dynamic_mem_usage());
    api.asd = nullptr;

    // If api was not stored in the stash, delete it. An example would be when an appid future
    // session is created, but it doesn't get attached to a snort flow (because the packets for the
    // future session were never received by snort), api object is not stored in the stash.
    if (!api.flags.stored_in_stash)
        delete &api;

    inspector.rem_ref();
}

AppIdSession* AppIdSession::create_future_session(const Packet* ctrlPkt, const SfIp* cliIp,
    uint16_t cliPort, const SfIp* srvIp, uint16_t srvPort, IpProtocol proto,
    SnortProtocolId snort_protocol_id, OdpContext& odp_ctxt, bool swap_app_direction,
    bool bidirectional, bool expect_persist)
{
    enum PktType type = get_pkt_type_from_ip_proto(proto);

    if (type == PktType::NONE)
    {
        APPID_LOG(ctrlPkt, TRACE_DEBUG_LEVEL, "Failed to create a related flow - invalid protocol %u\n",
            (unsigned)proto);
        return nullptr;
    }

    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];

    AppIdInspector* inspector = static_cast<AppIdInspector*>
        (InspectorManager::get_inspector(MOD_NAME, MOD_USAGE));
    assert(inspector);

    AppIdSession* asd = new AppIdSession(proto, cliIp, cliPort, *inspector, odp_ctxt,
        ctrlPkt->pkth->address_space_id
#ifndef DISABLE_TENANT_ID
        ,ctrlPkt->pkth->tenant_id
#endif
        );
    is_session_monitored(asd->flags, ctrlPkt, *inspector);

    if (Stream::set_snort_protocol_id_expected(ctrlPkt, type, proto, cliIp,
        cliPort, srvIp, srvPort, snort_protocol_id, asd, swap_app_direction, false,
        bidirectional, expect_persist))
    {
        sfip_ntop(cliIp, src_ip, sizeof(src_ip));
        sfip_ntop(srvIp, dst_ip, sizeof(dst_ip));
        APPID_LOG(ctrlPkt, TRACE_DEBUG_LEVEL, "Failed to create a related flow for %s-%u -> %s-%u %u\n",
            src_ip, (unsigned)cliPort, dst_ip, (unsigned)srvPort, (unsigned)proto);
        delete asd;
        asd = nullptr;
    }
    else
    {
        sfip_ntop(cliIp, src_ip, sizeof(src_ip));
        sfip_ntop(srvIp, dst_ip, sizeof(dst_ip));
        APPID_LOG(ctrlPkt, TRACE_DEBUG_LEVEL, "Related flow created for %s-%u -> %s-%u %u\n",
            src_ip, (unsigned)cliPort, dst_ip, (unsigned)srvPort, (unsigned)proto);
        asd->in_expected_cache = true;
    }

    return asd;
}

void AppIdSession::initialize_future_session(AppIdSession& expected, uint64_t session_flags)
{

    expected.set_session_flags(session_flags |
        get_session_flags(
        APPID_SESSION_SPECIAL_MONITORED |
        APPID_SESSION_DISCOVER_APP |
        APPID_SESSION_DISCOVER_USER));

    expected.service_disco_state = APPID_DISCO_STATE_FINISHED;
    expected.client_disco_state = APPID_DISCO_STATE_FINISHED;
}

void AppIdSession::reinit_session_data(AppidChangeBits& change_bits,
    const ThirdPartyAppIdContext* curr_tp_appid_ctxt)
{
    misc_app_id = APP_ID_NONE;

    //data
    if (is_service_over_ssl(tp_app_id))
    {
        api.payload.reset();
        tp_payload_app_id = APP_ID_NONE;
        clear_session_flags(APPID_SESSION_CONTINUE);
        if (!api.hsessions.empty())
            api.hsessions[0]->set_field(MISC_URL_FID, nullptr, change_bits);
    }

    //service
    if (!get_session_flags(APPID_SESSION_STICKY_SERVICE))
    {
        api.service.reset();
        tp_app_id = APP_ID_NONE;
        service_disco_state = APPID_DISCO_STATE_NONE;
        service_detector = nullptr;
        service_search_state = SESSION_SERVICE_SEARCH_STATE::START;
        free_flow_data_by_mask(APPID_SESSION_DATA_SERVICE_MODSTATE_BIT);
    }

    //client
    api.client.reset();
    client_inferred_service_id = APP_ID_NONE;
    client_disco_state = APPID_DISCO_STATE_NONE;
    free_flow_data_by_mask(APPID_SESSION_DATA_CLIENT_MODSTATE_BIT);

    //3rd party cleaning
    if (tpsession and need_to_delete_tp_conn(curr_tp_appid_ctxt))
        tpsession->reset();
    else if (tpsession)
        tpsession->set_state(TP_STATE_TERMINATED);

    init_tpPackets = 0;
    resp_tpPackets = 0;

    std::for_each(api.hsessions.begin(), api.hsessions.end(),
        [](const std::unique_ptr<AppIdHttpSession>& hsession)
        {
            hsession->scan_flags &= ~SCAN_HTTP_HOST_URL_FLAG;
        });
    clear_session_flags(APPID_SESSION_SERVICE_DETECTED |
        APPID_SESSION_CLIENT_DETECTED | APPID_SESSION_SSL_SESSION |
        APPID_SESSION_HTTP_SESSION | APPID_SESSION_APP_REINSPECT);
}

void AppIdSession::sync_with_snort_protocol_id(AppId newAppId, Packet* p, AppidChangeBits& change_bits)
{
    if (newAppId  <= APP_ID_NONE or newAppId >= SF_APPID_MAX)
        return;

    // Certain AppIds are not useful to identifying snort inspector choices
    switch (newAppId)
    {
    case APP_ID_FTPS:
    case APP_ID_FTPSDATA:

    case APP_ID_ARCSERVE:

    // These all are variants of HTTPS
    case APP_ID_DDM_SSL:
    case APP_ID_MSFT_GC_SSL:
    case APP_ID_NSIIOPS:
    case APP_ID_SF_APPLIANCE_MGMT:
    case APP_ID_HTTPS:

    case APP_ID_IMAPS:
    case APP_ID_IRCS:
    case APP_ID_LDAPS:
    case APP_ID_NNTPS:
    case APP_ID_POP3S:
    case APP_ID_SMTPS:
    case APP_ID_SSHELL:
    case APP_ID_TELNETS:
        return;

    default:
            break;
    }

    const AppInfoTableEntry* entry = odp_ctxt.get_app_info_mgr().get_app_info_entry(newAppId);
    if (!entry)
        return;

    SnortProtocolId tmp_snort_protocol_id = entry->snort_protocol_id;
    // A particular APP_ID_xxx may not be assigned a service_snort_key value
    // in the appMapping.data file entry; so ignore the snort_protocol_id ==
    // UNKNOWN_PROTOCOL_ID case.
    if (tmp_snort_protocol_id)
    {
        if (tmp_snort_protocol_id != snort_protocol_id)
        {
            if (tmp_snort_protocol_id != p->flow->ssn_state.snort_protocol_id)
                change_bits.set(APPID_PROTOCOL_ID_BIT);
            snort_protocol_id = tmp_snort_protocol_id;
            Stream::set_snort_protocol_id(p->flow, tmp_snort_protocol_id, true);
        }
    }
}

void AppIdSession::check_ssl_detection_restart(AppidChangeBits& change_bits,
    const ThirdPartyAppIdContext* curr_tp_appid_ctxt)
{
    if (get_session_flags(APPID_SESSION_DECRYPTED) or !flow->is_proxied())
        return;

    AppId service_id = pick_service_app_id();
    bool isSsl = is_service_over_ssl(service_id);

    // A session could either:
    // 1. Start off as SSL - captured with isSsl flag, OR
    // 2. It could start off as a non-SSL session and later change to SSL. For example, FTP->FTPS.
    //    In this case APPID_SESSION_ENCRYPTED flag is set by the protocol state machine.
    if (get_session_flags(APPID_SESSION_ENCRYPTED) or isSsl)
    {
        set_session_flags(APPID_SESSION_DECRYPTED);
        encrypted.service_id = service_id;
        encrypted.payload_id = pick_ss_payload_app_id();
        encrypted.client_id = pick_ss_client_app_id();
        encrypted.misc_id = pick_ss_misc_app_id();
        encrypted.referred_id = pick_ss_referred_payload_app_id();

        if (odp_ctxt.is_appid_cpu_profiler_running())
        {
            odp_ctxt.get_appid_cpu_profiler_mgr().check_appid_cpu_profiler_table_entry(api.asd, encrypted.service_id, encrypted.client_id, encrypted.payload_id, encrypted.misc_id);
            this->stats.processing_time = 0;
            this->stats.cpu_profiler_pkt_count = 0;
        }

        reinit_session_data(change_bits, curr_tp_appid_ctxt);
        APPID_LOG(CURRENT_PACKET, TRACE_DEBUG_LEVEL, "SSL decryption is available, restarting app detection\n");

        // APPID_SESSION_ENCRYPTED is set upon receiving a command which upgrades the session to
        // SSL. Next packet after the command will have encrypted traffic.  In the case of a
        // session which starts as SSL, current packet itself is encrypted. Set the special flag
        // APPID_SESSION_APP_REINSPECT_SSL which allows reinspection of this packet.
        if (isSsl)
            set_session_flags(APPID_SESSION_APP_REINSPECT_SSL);
    }
}

void AppIdSession::check_tunnel_detection_restart()
{
    if (tp_payload_app_id != APP_ID_HTTP_TUNNEL or get_session_flags(APPID_SESSION_HTTP_TUNNEL))
        return;

    AppIdHttpSession* hsession = get_current_http_session();
    if (!hsession or !hsession->get_tunnel())
        return;

    APPID_LOG(CURRENT_PACKET, TRACE_DEBUG_LEVEL, "Found HTTP Tunnel, restarting app Detection\n");

    if (odp_ctxt.is_appid_cpu_profiler_running())
    {
        odp_ctxt.get_appid_cpu_profiler_mgr().check_appid_cpu_profiler_table_entry(api.asd, api.get_service_app_id(), api.get_client_app_id(), api.get_payload_app_id(), api.get_misc_app_id());
        this->stats.processing_time = 0;
        this->stats.cpu_profiler_pkt_count = 0;
    }

    // service
    if (api.service.get_id() == api.service.get_port_service_id())
        api.service.set_id(APP_ID_NONE, odp_ctxt);
    api.service.set_port_service_id(APP_ID_NONE);
    api.service.reset();
    service_disco_state = APPID_DISCO_STATE_NONE;
    service_detector = nullptr;
    free_flow_data_by_mask(APPID_SESSION_DATA_SERVICE_MODSTATE_BIT);

    // client
    api.client.reset();
    client_inferred_service_id = APP_ID_NONE;
    client_disco_state = APPID_DISCO_STATE_NONE;
    free_flow_data_by_mask(APPID_SESSION_DATA_CLIENT_MODSTATE_BIT);
    client_candidates.clear();

    init_tpPackets = 0;
    resp_tpPackets = 0;
    std::for_each(api.hsessions.begin(), api.hsessions.end(),
        [](const std::unique_ptr<AppIdHttpSession>& hsession)
        {
            hsession->scan_flags &= ~SCAN_HTTP_HOST_URL_FLAG;
        });
    clear_session_flags(APPID_SESSION_SERVICE_DETECTED | APPID_SESSION_CLIENT_DETECTED |
        APPID_SESSION_HTTP_SESSION | APPID_SESSION_APP_REINSPECT);

    set_session_flags(APPID_SESSION_HTTP_TUNNEL);

}

void AppIdSession::check_app_detection_restart(AppidChangeBits& change_bits,
    const ThirdPartyAppIdContext* curr_tp_appid_ctxt)
{
    check_ssl_detection_restart(change_bits, curr_tp_appid_ctxt);
    check_tunnel_detection_restart();
}

void AppIdSession::update_encrypted_app_id(AppId service_id)
{
    switch (service_id)
    {
    case APP_ID_HTTP:
        if (misc_app_id == APP_ID_NSIIOPS or
            misc_app_id == APP_ID_DDM_SSL or
            misc_app_id == APP_ID_MSFT_GC_SSL or
            misc_app_id == APP_ID_SF_APPLIANCE_MGMT)
        {
            break;
        }
        misc_app_id = APP_ID_HTTPS;
        break;
    case APP_ID_SMTP:
        misc_app_id = APP_ID_SMTPS;
        break;
    case APP_ID_NNTP:
        misc_app_id = APP_ID_NNTPS;
        break;
    case APP_ID_IMAP:
        misc_app_id = APP_ID_IMAPS;
        break;
    case APP_ID_SHELL:
        misc_app_id = APP_ID_SSHELL;
        break;
    case APP_ID_LDAP:
        misc_app_id = APP_ID_LDAPS;
        break;
    case APP_ID_FTP_DATA:
        misc_app_id = APP_ID_FTPSDATA;
        break;
    case APP_ID_FTP:
        misc_app_id = APP_ID_FTPS;
        break;
    case APP_ID_TELNET:
        misc_app_id = APP_ID_TELNET;
        break;
    case APP_ID_IRC:
        misc_app_id = APP_ID_IRCS;
        break;
    case APP_ID_POP3:
        misc_app_id = APP_ID_POP3S;
        break;
    case APP_ID_HTTP3:
    case APP_ID_SMB_OVER_QUIC:
        misc_app_id = APP_ID_QUIC;
    default:
        break;
    }
}

void AppIdSession::examine_ssl_metadata(AppidChangeBits& change_bits, bool partial_inspect)
{
    assert(tsession);
    AppId client_id = 0;
    AppId payload_id = 0;
    const char* tls_str = nullptr;

    if (!partial_inspect and !tsession->get_tls_handshake_done())
    {
        return;
    }

    if (tsession->is_tls_data_finished())
    {
        if (tsession->is_tls_host_published() == false)
        {
            change_bits.set(APPID_TLSHOST_BIT);
        }
        return;
    }


    bool match_found = false;

    if ((scan_flags & SCAN_SSL_HOST_FLAG) and !(scan_flags & SCAN_SPOOFED_SNI_FLAG) and (tls_str = tsession->get_tls_sni()))
    {
        size_t size = strlen(tls_str);
        if (odp_ctxt.get_host_matchers().scan_hostname((const uint8_t*)tls_str, size,
            client_id, payload_id))
        {
            if (api.client.get_id() == APP_ID_NONE or api.client.get_id() == APP_ID_SSL_CLIENT)
                set_client_appid_data(client_id, change_bits);
            set_payload_appid_data(payload_id);
            match_found = true;
            if (api.get_tls_host() and (strcmp(api.get_tls_host(), tls_str) != 0))
                tsession->set_tls_host_published(false);
            tsession->set_matched_tls_type(MatchedTlsType::MATCHED_TLS_SNI);
        }
        scan_flags &= ~SCAN_SSL_HOST_FLAG;
    }
    if (!match_found and (scan_flags & SCAN_SSL_CERTIFICATE_FLAG) and (tls_str = tsession->get_tls_cname()))
    {
        size_t size = strlen(tls_str);
        if (odp_ctxt.get_host_matchers().scan_cname((const uint8_t*)tls_str, size,
            client_id, payload_id))
        {
            if (api.client.get_id() == APP_ID_NONE or api.client.get_id() == APP_ID_SSL_CLIENT)
                set_client_appid_data(client_id, change_bits);
            set_payload_appid_data(payload_id);
            match_found = true;
            if (api.get_tls_host() and (strcmp(api.get_tls_host(), tls_str) != 0))
                tsession->set_tls_host_published(false);
            tsession->set_matched_tls_type(MatchedTlsType::MATCHED_TLS_CNAME);
        }
        scan_flags &= ~SCAN_SSL_CERTIFICATE_FLAG;
    }

    if (!match_found and (scan_flags & SCAN_SSL_ORG_UNIT_FLAG) and (tls_str = tsession->get_tls_org_unit()) )
    {
        size_t size = strlen(tls_str);
        if (odp_ctxt.get_host_matchers().scan_cname((const uint8_t*)tls_str, size,
            client_id, payload_id))
        {
            if (api.client.get_id() == APP_ID_NONE or api.client.get_id() == APP_ID_SSL_CLIENT)
                set_client_appid_data(client_id, change_bits);
            set_payload_appid_data(payload_id);
            match_found = true;
            if (api.get_tls_host() and (strcmp(api.get_tls_host(), tls_str) != 0))
                tsession->set_tls_host_published(false);
            tsession->set_matched_tls_type(MatchedTlsType::MATCHED_TLS_ORG_UNIT);
        }
    }
    if (!match_found and (scan_flags & SCAN_SSL_ALT_NAME) and (tls_str = tsession->get_tls_first_alt_name()))
    {
        size_t size = strlen(tls_str);
        if (odp_ctxt.get_host_matchers().scan_hostname((const uint8_t*)tls_str, size,
            client_id, payload_id))
        {
            if (api.client.get_id() == APP_ID_NONE or api.client.get_id() == APP_ID_SSL_CLIENT)
                set_client_appid_data(client_id, change_bits);
            set_payload_appid_data(payload_id);
            if (api.get_tls_host() and (strcmp(api.get_tls_host(), tls_str) != 0))
                tsession->set_tls_host_published(false);
            tsession->set_matched_tls_type(MatchedTlsType::MATCHED_TLS_FIRST_SAN);
        }
        scan_flags &= ~SCAN_SSL_HOST_FLAG;
    }

    if (!tsession->is_tls_host_published())
    {
        if (const char* selected_tls_host = tsession->get_tls_host())
        {
            api.set_tls_host(selected_tls_host);
            api.set_tls_sni(tsession->get_tls_sni());
            change_bits.set(APPID_TLSHOST_BIT);
            if (const char* tls_type = tsession->get_matched_tls_type_str())
                APPID_LOG(CURRENT_PACKET, TRACE_DEBUG_LEVEL,
                    "tls host selected %s: %s\n", tls_type, selected_tls_host);
        }
    }
    else if (tsession->is_tls_host_mismatched() and
            (api.get_tls_host() and tsession->get_tls_host() and (strcmp(api.get_tls_host(), tsession->get_tls_host()) != 0)))
    {
        api.set_tls_host(tsession->get_tls_host());
        api.set_tls_sni(tsession->get_tls_sni());
        change_bits.set(APPID_TLSHOST_BIT);
    }
}

void AppIdSession::examine_rtmp_metadata(AppidChangeBits& change_bits)
{
    AppId service_id = APP_ID_NONE;
    AppId client_id = APP_ID_NONE;
    AppId payload_id = APP_ID_NONE;
    AppId referred_payload_id = APP_ID_NONE;
    char* version = nullptr;

    AppIdHttpSession* hsession = get_current_http_session();
    if (!hsession)
        return;

    const string* field;
    if ((hsession->scan_flags & SCAN_HTTP_USER_AGENT_FLAG) and
        hsession->client.get_id() <= APP_ID_NONE and
        (field = hsession->get_field(REQ_AGENT_FID)))
    {
        char *agent_version = nullptr;
        HttpPatternMatchers& http_matchers = get_odp_ctxt().get_http_matchers();

        http_matchers.identify_user_agent(field->c_str(), field->size(), service_id,
            client_id, &agent_version);

        hsession->set_client(client_id, change_bits, "User Agent", agent_version);

        // do not overwrite a previously-set service
        if ( api.service.get_id() <= APP_ID_NONE )
            set_service_appid_data(service_id, change_bits);

        hsession->scan_flags &= ~SCAN_HTTP_USER_AGENT_FLAG;
        snort_free(agent_version);
    }

    if (const char* url = hsession->get_cfield(MISC_URL_FID))
    {
        HttpPatternMatchers& http_matchers = odp_ctxt.get_http_matchers();
        const char* referer = hsession->get_cfield(REQ_REFERER_FID);
        if ((http_matchers.get_appid_from_url(nullptr, url, &version,
            referer, &client_id, &service_id, &payload_id,
            &referred_payload_id, true, odp_ctxt)) or
            (http_matchers.get_appid_from_url(nullptr, url, &version,
            referer, &client_id, &service_id, &payload_id,
            &referred_payload_id, false, odp_ctxt)))
        {
            // do not overwrite a previously-set client or service
            if (hsession->client.get_id() <= APP_ID_NONE)
                hsession->set_client(client_id, change_bits, "URL");
            if (api.service.get_id() <= APP_ID_NONE)
                set_service_appid_data(service_id, change_bits);

            // DO overwrite a previously-set payload
            hsession->set_payload(payload_id, change_bits, "URL");
            hsession->set_referred_payload(referred_payload_id, change_bits);
        }
    }
}

void AppIdSession::set_client_appid_data(AppId id, const char* version, bool published)
{
    if (id <= APP_ID_NONE or id == APP_ID_HTTP)
        return;

    if (id == APP_ID_SSL_CLIENT and api.service.get_id() == APP_ID_QUIC)
    {
        id = APP_ID_QUIC;
    }

    AppId cur_id = api.client.get_id();
    if (id != cur_id)
    {
        if (cur_id)
            if (odp_ctxt.get_app_info_mgr().get_priority(cur_id) >
                odp_ctxt.get_app_info_mgr().get_priority(id))
                return;
        api.client.set_id(id);
    }
    if (!version)
        return;
    api.client.set_version(version);

    if (!published)
        client_info_unpublished = true;
}

void AppIdSession::set_client_appid_data(AppId id, AppidChangeBits& change_bits, const char* version)
{
    set_client_appid_data(id, version, true);
    if (version)
        change_bits.set(APPID_CLIENT_INFO_BIT);
}

void AppIdSession::set_payload_appid_data(AppId id, const char* version)
{
    if (id <= APP_ID_NONE)
        return;

    if (odp_ctxt.get_app_info_mgr().get_priority(api.payload.get_id()) >
        odp_ctxt.get_app_info_mgr().get_priority(id))
        return;
    api.payload.set_id(id);
    api.payload.set_version(version);
}

void AppIdSession::set_service_appid_data(AppId id, AppidChangeBits& change_bits, const char* version)
{
    if (id <= APP_ID_NONE)
        return;

    // 3rd party is in INIT state after processing first GET request.
    if (id == APP_ID_HTTP)
    {
        if (client_inferred_service_id == APP_ID_NONE)
            client_inferred_service_id = id;
        return;
    }

    api.service.update(id, version);
    if (version)
        change_bits.set(APPID_SERVICE_INFO_BIT);
}

bool AppIdSession::is_svc_server_only() const
{
    return resp_pkts_before_init > odp_ctxt.max_packet_before_server_only;
}

bool AppIdSession::is_svc_taking_too_much_time() const
{
    return (init_pkts_without_reply > odp_ctxt.max_packet_service_fail_ignore_bytes or
        (init_pkts_without_reply > odp_ctxt.max_packet_before_service_fail and
        init_bytes_without_reply > odp_ctxt.max_bytes_before_service_fail));
}

bool AppIdSession::is_midstream_svc_taking_too_much_time() const
{
    return srv_midstream_packet_inspected >= odp_ctxt.max_midstream_packet_before_service_fail;
}

void AppIdSession::delete_session_data()
{
    if (flow)
        flow->sub_mem(api.dynamic_mem_usage());
    api.service.reset();
    api.client.reset();
    api.payload.reset();
    api.delete_session_data();
    delete tsession;
    tsession = nullptr;
}

int AppIdSession::add_flow_data(AppIdFlowData* data, unsigned id)
{
    auto it = flow_data.find(id);
    if (it != flow_data.end())
        return -1;

    flow_data[id] = data;
    return 0;
}

AppIdFlowData* AppIdSession::get_flow_data(unsigned id) const
{
    auto it = flow_data.find(id);
    if (it != flow_data.end())
    {
        assert(id == it->first);
        return it->second;
    }
    else
        return nullptr;
}

void AppIdSession::free_flow_data()
{
    std::for_each(std::cbegin(flow_data), std::cend(flow_data),
        [](const std::pair<unsigned, AppIdFlowData*>& p)
        {
            delete p.second;
        });
    flow_data.clear();
}

void AppIdSession::free_flow_data_by_id(unsigned id)
{
    auto it = flow_data.find(id);
    if (it != flow_data.end())
    {
        assert(id == it->first);
        delete it->second;
        flow_data.erase(it);
    }
}

void AppIdSession::free_flow_data_by_mask(unsigned mask)
{
    for (auto it = flow_data.cbegin(); it != flow_data.cend();)
    {
        if (!mask or (it->first & mask))
        {
            delete it->second;
            it = flow_data.erase(it);
        }
        else
            ++it;
    }
}

int AppIdSession::add_flow_data_id(uint16_t port, ServiceDetector* service)
{
    if (service_detector)
        return -1;
    service_detector = service;
    set_service_port(port);
    return 0;
}

void AppIdSession::stop_service_inspection(Packet* p, AppidSessionDirection direction)
{
    if (direction == APP_ID_FROM_INITIATOR)
    {
        set_service_ip(*p->ptrs.ip_api.get_dst());
        set_service_port(p->ptrs.dp);
    }
    else
    {
        set_service_ip(*p->ptrs.ip_api.get_src());
        set_service_port(p->ptrs.sp);
    }

    service_disco_state = APPID_DISCO_STATE_FINISHED;

    if (api.payload.get_id() == APP_ID_NONE and
        (is_tp_appid_available() or get_session_flags(APPID_SESSION_NO_TPI)))
        api.payload.set_id(APP_ID_UNKNOWN);

    set_session_flags(APPID_SESSION_SERVICE_DETECTED);
    clear_session_flags(APPID_SESSION_CONTINUE);
}

AppId AppIdSession::pick_service_app_id() const
{
    AppId rval = APP_ID_NONE;

    if (api.service.get_alpn_service_app_id() > APP_ID_NONE)
        return api.service.get_alpn_service_app_id();

    if (!tp_appid_ctxt)
    {
        if (is_service_detected())
        {
            if ((rval = api.service.get_id()) > APP_ID_NONE)
                return rval;
            else if (first_pkt_service_id > APP_ID_NONE)
                return first_pkt_service_id;
            else
                rval = APP_ID_UNKNOWN;
        }
        else if (first_pkt_service_id > APP_ID_NONE)
            return first_pkt_service_id;
    }
    else
    {
        if (is_service_detected())
        {
            bool deferred = api.service.get_deferred() or tp_app_id_deferred;

            if (api.service.get_id() > APP_ID_NONE and !deferred)
                return api.service.get_id();
            if (first_pkt_service_id > APP_ID_NONE)
                return first_pkt_service_id;

            if (is_tp_appid_available())
            {
                if (tp_app_id > APP_ID_NONE)
                    return tp_app_id;
                else if (deferred)
                    return api.service.get_id();
                else
                    rval = APP_ID_UNKNOWN;
            }
            else
                rval = tp_app_id;
        }
        else if (tp_app_id > APP_ID_NONE)
            return tp_app_id;
        else if (first_pkt_service_id > APP_ID_NONE)
            return first_pkt_service_id;
    }

    if (client_inferred_service_id > APP_ID_NONE)
        return client_inferred_service_id;

    if (api.service.get_port_service_id() > APP_ID_NONE)
        return api.service.get_port_service_id();

    if (rval == APP_ID_NONE or
        (rval == APP_ID_UNKNOWN and encrypted.service_id > APP_ID_NONE))
        return encrypted.service_id;

    return rval;
}

AppId AppIdSession::pick_ss_misc_app_id() const
{
    if (api.service.get_id() == APP_ID_HTTP2 or
        (api.service.get_id() == APP_ID_HTTP3 and !api.hsessions.empty()))
        return APP_ID_NONE;

    if (misc_app_id > APP_ID_NONE)
        return misc_app_id;

    AppId tmp_id = APP_ID_NONE;
    if (!api.hsessions.empty())
        tmp_id = api.hsessions[0]->misc_app_id;
    if (tmp_id > APP_ID_NONE)
        return tmp_id;

    return encrypted.misc_id;
}

AppId AppIdSession::pick_ss_client_app_id() const
{
    bool prefer_eve_client = use_eve_client_app_id();
    if (api.service.get_id() == APP_ID_HTTP2 and !prefer_eve_client)
    {
        api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_APPID);
        return APP_ID_NONE;
    }

    if (api.service.get_id() == APP_ID_HTTP3 and !api.hsessions.empty())
        return APP_ID_NONE;

    if (prefer_eve_client)
    {
        api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_TLS_FP);
        return api.client.get_eve_client_app_id();
    }

    AppId tmp_id = APP_ID_NONE;
    if (!api.hsessions.empty())
        tmp_id = api.hsessions[0]->client.get_id();
    if (tmp_id > APP_ID_NONE)
    {
        api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_APPID);
        return tmp_id;
    }

    if (api.client.get_id() > APP_ID_NONE)
    {
        api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_APPID);
        return api.client.get_id();
    }

    if (first_pkt_client_id > APP_ID_NONE)
    {
        api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_APPID);
        return first_pkt_client_id;
    }

    api.client.set_eve_client_app_detect_type(CLIENT_APP_DETECT_APPID);
    return encrypted.client_id;
}

AppId AppIdSession::check_first_pkt_tp_payload_app_id() const
{
    if (get_session_flags(APPID_SESSION_FIRST_PKT_CACHE_MATCHED) and
        (api.payload.get_id() <= APP_ID_NONE))
    {
        if ((first_pkt_payload_id > APP_ID_NONE) and (tp_payload_app_id > APP_ID_NONE))
        {
            return tp_payload_app_id;
        }
    }
    return APP_ID_NONE;
}

AppId AppIdSession::pick_ss_payload_app_id(AppId service_id) const
{
    if (service_id == APP_ID_HTTP2 or
        (service_id == APP_ID_HTTP3 and !api.hsessions.empty()))
        return APP_ID_NONE;

    if (tp_payload_app_id_deferred)
        return tp_payload_app_id;

    AppId tmp_id = APP_ID_NONE;
    if (!api.hsessions.empty())
        tmp_id = api.hsessions[0]->payload.get_id();
    if (tmp_id > APP_ID_NONE)
    {
        if (tmp_id == APP_ID_HTTP_TUNNEL)
        {
            AppId first_pkt_payload_appid = check_first_pkt_tp_payload_app_id();
            if (first_pkt_payload_appid > APP_ID_NONE)
                return first_pkt_payload_appid;
            else if (api.payload.get_id() > APP_ID_NONE)
                return api.payload.get_id();
            else if (tp_payload_app_id > APP_ID_NONE)
                return tp_payload_app_id;
            else if (first_pkt_payload_id > APP_ID_NONE)
                return first_pkt_payload_id;
        }
        else
            return tmp_id;
    }

    AppId first_pkt_payload_appid = check_first_pkt_tp_payload_app_id();
    if (first_pkt_payload_appid > APP_ID_NONE)
        return first_pkt_payload_appid;

    if (api.payload.get_id() > APP_ID_NONE)
        return api.payload.get_id();

    if (tp_payload_app_id > APP_ID_NONE)
        return tp_payload_app_id;

    if (encrypted.payload_id > APP_ID_NONE)
        return encrypted.payload_id;

    if (first_pkt_payload_id > APP_ID_NONE)
        return first_pkt_payload_id;

    // APP_ID_UNKNOWN is valid only for HTTP type services
    if (tmp_id == APP_ID_UNKNOWN)
        return tmp_id;

    if (api.payload.get_id() == APP_ID_UNKNOWN and
        appid_api.is_service_http_type(service_id))
        return APP_ID_UNKNOWN;

    return APP_ID_NONE;
}

AppId AppIdSession::pick_ss_payload_app_id() const
{
    AppId service_id = pick_service_app_id();

    return pick_ss_payload_app_id(service_id);
}

AppId AppIdSession::pick_ss_referred_payload_app_id() const
{
    if (api.service.get_id() == APP_ID_HTTP2 or api.service.get_id() == APP_ID_HTTP3)
        return APP_ID_NONE;

    AppId tmp_id = APP_ID_NONE;
    if (!api.hsessions.empty())
        tmp_id = api.hsessions[0]->referred_payload_app_id;
    if (tmp_id > APP_ID_NONE)
        return tmp_id;

    return encrypted.referred_id;
}

void AppIdSession::set_ss_application_ids(AppId service_id, AppId client_id, AppId payload_id,
    AppId misc_id, AppId referred_id, AppidChangeBits& change_bits)
{
    assert(flow);
    api.set_ss_application_ids(service_id, client_id, payload_id, misc_id, referred_id, change_bits, *flow);
}

void AppIdSession::set_ss_application_ids(AppId client_id, AppId payload_id,
    AppidChangeBits& change_bits)
{
    assert(flow);
    api.set_ss_application_ids(client_id, payload_id, change_bits, *flow);
}

void AppIdSession::set_ss_application_ids_payload(AppId payload_id,
    AppidChangeBits& change_bits)
{
    assert(flow);
    api.set_ss_application_ids_payload(payload_id, change_bits, *flow);
}

void AppIdSession::set_application_ids_service(AppId service_id, AppidChangeBits& change_bits)
{
    assert(flow);
    api.set_application_ids_service(service_id, change_bits, *flow);
}

void AppIdSession::reset_session_data(AppidChangeBits& change_bits)
{
    delete_session_data();
    api.hsessions.clear();

    tp_payload_app_id = APP_ID_UNKNOWN;
    tp_app_id = APP_ID_UNKNOWN;

    if (tpsession and need_to_delete_tp_conn(pkt_thread_tp_appid_ctxt))
        tpsession->reset();
    else if (tpsession)
        tpsession->set_state(TP_STATE_TERMINATED);

    change_bits.reset();
    change_bits.set(APPID_RESET_BIT);
}

void AppIdSession::clear_http_flags()
{
    if (!get_session_flags(APPID_SESSION_SPDY_SESSION))
    {
        clear_session_flags(APPID_SESSION_CHP_INSPECTING);
        if (this->tpsession)
            this->tpsession->clear_attr(TP_ATTR_CONTINUE_MONITORING);
    }
}

void AppIdSession::clear_http_data()
{
    if (api.hsessions.empty())
        return;
    api.hsessions[0]->clear_all_fields();
}

AppIdHttpSession* AppIdSession::get_http_session(uint32_t stream_index) const
{
    if (stream_index < api.hsessions.size())
        return api.hsessions[stream_index].get();
    else
        return nullptr;
}

AppIdHttpSession* AppIdSession::create_http_session(int64_t stream_id)
{
    while (api.hsessions.size() >= pkt_thread_odp_ctxt->max_http_streams_per_flow)
    {
        APPID_LOG(SAFE_CURRENT_PACKET, TRACE_DEBUG_LEVEL, "Max HTTP sessions reached (%d), deleting oldest session\n", pkt_thread_odp_ctxt->max_http_streams_per_flow);
        auto oldest = api.hsessions.begin();
        flow->sub_mem((*oldest)->memory_usage());
        api.hsessions.erase(oldest);
    }
    auto hsession = std::make_unique<AppIdHttpSession>(*this, stream_id);
    auto tmp_hsession = hsession.get();
    api.hsessions.push_back(std::move(hsession));
    flow->add_mem(tmp_hsession->memory_usage());
    return tmp_hsession;
}

AppIdHttpSession* AppIdSession::get_matching_http_session(int64_t stream_id) const
{
    uint32_t matched_stream_index;
    return get_matching_http_session(stream_id, matched_stream_index);
}

AppIdHttpSession* AppIdSession::get_matching_http_session(int64_t stream_id, uint32_t& matched_stream_index) const
{
    for (uint32_t stream_index=0; stream_index < api.hsessions.size(); stream_index++)
    {
        if(stream_id == api.hsessions[stream_index]->get_httpx_stream_id())
        {
            matched_stream_index = stream_index;
            return api.hsessions[stream_index].get();
        }
    }
    return nullptr;
}

AppIdHttpSession *AppIdSession::get_current_http_session() const
{
    if (get_session_flags(APPID_SESSION_HTTP2_SESSION) and flow and flow->stream_intf)
    {
        int64_t stream_id;
        flow->stream_intf->get_stream_id(flow, stream_id);
        if (stream_id == 0xFFFFFFFF)
        {
            uint32_t num_hsessions = api.get_hsessions_size();
            return num_hsessions ? get_http_session(num_hsessions - 1) : nullptr;
        }
        return get_matching_http_session(stream_id);
    }
    return get_http_session();
}

void AppIdSession::delete_all_http_sessions()
{
    if (flow)
        flow->sub_mem(api.http_sessions_mem_usage());
    api.delete_all_http_sessions();
}

AppIdDnsSession* AppIdSession::create_dns_session()
{
    if (flow->stream_intf)
    {
        while (api.dsessions.size() >= pkt_thread_odp_ctxt->max_http_streams_per_flow)
        {
            auto oldest = api.dsessions.begin();
            flow->sub_mem(oldest->second->memory_usage());
            delete oldest->second;
            api.dsessions.erase(oldest);
        }
        int64_t stream_id;
        flow->stream_intf->get_stream_id(flow, stream_id);
        auto insert_result = api.dsessions.try_emplace(stream_id, nullptr);
        if (insert_result.second)
        {
            insert_result.first->second = new AppIdDnsSession();
            flow->add_mem(sizeof(AppIdDnsSession));
        }
        return insert_result.first->second;
    }
    else
    {
        if (api.dsession)
        {
            flow->sub_mem(api.dsession->memory_usage());
            delete api.dsession;
        }
        api.dsession = new AppIdDnsSession();
        flow->add_mem(sizeof(AppIdDnsSession));
        return api.dsession;
    }
}

AppIdDnsSession* AppIdSession::get_dns_session() const
{
    if (flow->stream_intf)
    {
        int64_t stream_id;
        flow->stream_intf->get_stream_id(flow, stream_id);
        if (stream_id == 0xFFFFFFFF) // no stream id is processing now, pick the last processed
        {
            if (!api.dsessions.empty())
                return std::prev(api.dsessions.end())->second;
            else
                return nullptr;
        }
        auto it = api.dsessions.find(stream_id);
        if (it != api.dsessions.end())
            return it->second;

        return nullptr;
    }
    else if (!api.dsessions.empty()) // flow data of inspector who handles stream_intf got deleted, take the last one
        return std::prev(api.dsessions.end())->second;
    else
        return api.dsession;
}

bool AppIdSession::is_tp_appid_done() const
{
    if (get_session_flags(APPID_SESSION_FUTURE_FLOW | APPID_SESSION_NO_TPI) or !tp_appid_ctxt)
        return true;

    if (!tpsession)
        return false;

    unsigned state = tpsession->get_state();
    return (state == TP_STATE_CLASSIFIED or state == TP_STATE_TERMINATED or
        state == TP_STATE_HA);
}

bool AppIdSession::is_tp_processing_done() const
{
    if (!get_session_flags(APPID_SESSION_NO_TPI) and
        (!is_tp_appid_done() or
        get_session_flags(APPID_SESSION_APP_REINSPECT | APPID_SESSION_APP_REINSPECT_SSL)))
        return false;

    return true;
}

bool AppIdSession::is_tp_appid_available() const
{
    if (tp_appid_ctxt)
    {
        if (!tpsession)
            return false;

        unsigned state = tpsession->get_state();

        return (state == TP_STATE_CLASSIFIED or state == TP_STATE_TERMINATED or
            state == TP_STATE_MONITORING);
    }

    return true;
}

bool AppIdSession::need_to_delete_tp_conn(const ThirdPartyAppIdContext* curr_tp_appid_ctxt) const
{
    // do not delete a third-party connection when reload third-party is in progress, and
    // third-party context swap isn't complete; since all open connections will be deleted
    // as part of the third-party reload pruning process.
    return (curr_tp_appid_ctxt and ((tpsession->get_ctxt_version() == curr_tp_appid_ctxt->get_version()) and
        !ThirdPartyAppIdContext::get_tp_reload_in_progress()));
}

void AppIdSession::set_tp_app_id(const Packet& p, AppidSessionDirection dir, AppId app_id,
    AppidChangeBits& change_bits)
{
    if (tp_app_id != app_id)
    {
        tp_app_id = app_id;
        const AppInfoTableEntry* entry =
            odp_ctxt.get_app_info_mgr().get_app_info_entry(tp_app_id);
        if (entry)
        {
            tp_app_id_deferred = (entry->flags & APPINFO_FLAG_DEFER) ? true : false;
            check_detector_callback(p, *this, dir, app_id, change_bits, entry);
        }
    }
}

void AppIdSession::set_tp_payload_app_id(const Packet& p, AppidSessionDirection dir, AppId app_id,
    AppidChangeBits& change_bits)
{
    if (tp_payload_app_id != app_id)
    {
        tp_payload_app_id = app_id;
        const AppInfoTableEntry* entry =
            odp_ctxt.get_app_info_mgr().get_app_info_entry(tp_payload_app_id);
        if (entry)
        {
            tp_payload_app_id_deferred = (entry->flags & APPINFO_FLAG_DEFER_PAYLOAD) ? true : false;
            check_detector_callback(p, *this, dir, app_id, change_bits, entry);
        }
    }
}

void AppIdSession::publish_shadow_traffic_event(
    const uint32_t& shadow_traffic_bits, snort::Flow* event_flow)
{
    if (shadow_traffic_bits == appid_previous_shadow_traffic_bits)
        return;

    const char* app_name;
    std::string str_print;
    const Packet* curr_packet = nullptr;

    if (shadow_traffic_bits & ShadowTraffic_Type_Domain_Fronting)
    {
        AppId payload_id = api.asd->get_api().get_payload_app_id();
        set_shadow_traffic_publishing_appid(payload_id);
    }

    AppId publishing_appid = get_shadow_traffic_publishing_appid();
    app_name = api.asd->get_odp_ctxt().get_app_info_mgr().get_app_name(publishing_appid);

    if ((appidDebug and appidDebug->is_active()) || (appid_trace_enabled))
    {
        curr_packet = SAFE_CURRENT_PACKET;
    }

    if (app_name == nullptr)
    {
        if ((shadow_traffic_bits & ShadowTraffic_Type_Domain_Fronting) &&
            !(shadow_traffic_bits & ~ShadowTraffic_Type_Domain_Fronting))
        {
            app_name = "unknown";
        }
        else
        {
            APPID_LOG(curr_packet, TRACE_DEBUG_LEVEL, "Appname is invalid, not publishing shadow traffic event without appname\n");
            return;
        }
    }

    ShadowTrafficEvent shadow_event(shadow_traffic_bits, "", "", app_name, ShadowTrafficDetectionSource::APPID);
    DataBus::publish(AppIdInspector::get_shadowtraffic_pub_id(),
        ShadowTrafficEventIds::SHADOWTRAFFIC_FLOW_DETECTED, shadow_event, event_flow);

    if (PacketTracer::is_active())
    {
        change_shadow_traffic_bits_to_string(shadow_traffic_bits, str_print);
        PacketTracer::log("ShadowTraffic: AppID published shadow traffic event, tag_type=0x%x (%s), "
            "application_name=%s\n",
            shadow_traffic_bits, str_print.c_str(), app_name);
    }

    if (appidDebug and appidDebug->is_active() and str_print.empty())
        change_shadow_traffic_bits_to_string(shadow_traffic_bits, str_print);

    APPID_LOG(curr_packet, TRACE_DEBUG_LEVEL,
        "AppID: ShadowTraffic Published event for: %s, application_name: %s(%d)\n",
        str_print.c_str(), app_name, publishing_appid);

    set_previous_shadow_traffic_bits(shadow_traffic_bits);
    reset_shadow_traffic_bits();
}

void AppIdSession::publish_appid_event(AppidChangeBits& change_bits, const Packet& p,
    bool is_httpx, uint32_t httpx_stream_index)
{
    if (!api.flags.stored_in_stash)
    {
        assert(p.flow);
        p.flow->set_attr(STASH_APPID_DATA, &api);
        api.flags.stored_in_stash = true;
    }

    if (!api.flags.published)
    {
        change_bits.set(APPID_CREATED_BIT);
        api.flags.published = true;
    }

    if (consumed_ha_data)
    {
        const AppIdHttpSession* hsession = get_http_session();
        if (hsession)
        {
            if (hsession->get_field(MISC_URL_FID))
                change_bits.set(APPID_URL_BIT);
            if (hsession->get_field(REQ_HOST_FID))
                change_bits.set(APPID_HOST_BIT);
        }

        if (api.get_tls_host())
            change_bits.set(APPID_TLSHOST_BIT);

        consumed_ha_data = false;
    }

    if (!(api.flags.finished || api.is_appid_inspecting_session()))
    {
        change_bits.set(APPID_DISCOVERY_FINISHED_BIT);
        api.flags.finished = true;
    }

    // Publish an event, if this is the first packet after appid processing
    if (get_session_flags(APPID_SESSION_DO_NOT_DECRYPT))
        clear_session_flags(APPID_SESSION_DO_NOT_DECRYPT);
    else if (change_bits.none())
        return;

    if (tsession and change_bits.test(APPID_TLSHOST_BIT))
    {
        tsession->set_tls_host_published(true);
    }

    std::string str;
    change_bits_to_string(change_bits, str);

    if ( is_httpx )
        timeline_logf(&p, "appid change %s stream %u", str.c_str(), httpx_stream_index);
    else
        timeline_logf(&p, "appid change %s", str.c_str());

    AppidEvent app_event(change_bits, is_httpx, httpx_stream_index, api, p);
    DataBus::publish(AppIdInspector::get_pub_id(), AppIdEventIds::ANY_CHANGE, app_event, p.flow);
    if (is_httpx)
        APPID_LOG(&p, TRACE_DEBUG_LEVEL, "Published event for changes: %s for HTTPX stream index %u\n",
            str.c_str(), httpx_stream_index);
    else
        APPID_LOG(&p, TRACE_DEBUG_LEVEL, "Published event for changes: %s\n",  str.c_str());
}

void AppIdSession::check_shadow_traffic_bits(AppId id, uint32_t& shadow_bits, AppId& publishing_appid, bool& is_publishing_set)
{
   if (id > APP_ID_NONE)
   {
        AppInfoAttrsType attributeBits = api.asd->get_odp_ctxt().get_app_info_mgr().getAttributeBits(id);
        if (attributeBits & ATTR_APPENCRYPTEDDNS)
        {
            shadow_bits |= ShadowTraffic_Type_Encrypted_DNS;
            if (!is_publishing_set)
            {
                publishing_appid = id;
                is_publishing_set = true;
            }
        }
	    if (attributeBits & ATTR_APPEVASIVEVPN)
        {
            shadow_bits |= ShadowTraffic_Type_Evasive_VPN;
            if (!is_publishing_set)
            {
                publishing_appid = id;
                is_publishing_set = true;
            }
        }
        if (attributeBits & ATTR_APPMULTIHOPPROXY)
        {
            shadow_bits |= ShadowTraffic_Type_Multihop_Proxy;
            if (!is_publishing_set)
            {
                publishing_appid = id;
                is_publishing_set = true;
            }
        }
    }
}

void AppIdSession::process_shadow_traffic_appids()
{
    uint32_t shadow_bits = 0;
    AppId publishing_appid = APP_ID_NONE;
    bool is_publishing_set = false;
    AppId service_id = api.get_service_app_id();
    AppId payload_id = api.get_payload_app_id();
    AppId client_id = api.get_client_app_id();
    AppId misc_id = api.get_misc_app_id();

    if (service_id > 0)
        check_shadow_traffic_bits(service_id, shadow_bits, publishing_appid, is_publishing_set);
    if (payload_id > 0)
        check_shadow_traffic_bits(payload_id, shadow_bits, publishing_appid, is_publishing_set);
    if (client_id > 0)
        check_shadow_traffic_bits(client_id, shadow_bits, publishing_appid, is_publishing_set);
    if (misc_id > 0)
        check_shadow_traffic_bits(misc_id, shadow_bits, publishing_appid, is_publishing_set);

    if (shadow_bits != 0)
    {
        set_shadow_traffic_bits(shadow_bits);
        set_shadow_traffic_publishing_appid(publishing_appid);
    }
}

void AppIdSession::check_domain_fronting_status(const std::string& host)
{
    TLSDomainFrontCheckEvent domain_front_event(api.asd->get_cert_key(), host.c_str());
    DataBus::publish(AppIdInspector::get_pub_id(), AppIdEventIds::DOMAIN_FRONTING, domain_front_event);
    if (DomainFrontingStatus::MISMATCH == domain_front_event.get_cert_lookup_verdict())
    {
        uint32_t shadow_bits = get_shadow_traffic_bits();
        shadow_bits |= ShadowTraffic_Type_Domain_Fronting;
        set_shadow_traffic_bits(shadow_bits);
    }
}

void AppIdSession::handle_http2_stream_end_event(const int64_t stream_id)
{
    for(auto it = api.hsessions.begin(); it != api.hsessions.end(); ++it)
    {
        if ((*it)->get_httpx_stream_id() == stream_id)
        {
            APPID_LOG(SAFE_CURRENT_PACKET, TRACE_DEBUG_LEVEL, "HTTP2 stream ended, deleting HTTP session for stream: %ld\n", stream_id);
            flow->sub_mem((*it)->memory_usage());
            api.hsessions.erase(it);
            break;
        }
    }
    
    auto dns_session = api.dsessions.find(stream_id);
    if (dns_session != api.dsessions.end())
    {
        APPID_LOG(SAFE_CURRENT_PACKET, TRACE_DEBUG_LEVEL, "HTTP2 stream ended, deleting DNS session for stream: %ld\n", stream_id);
        flow->sub_mem(dns_session->second->memory_usage());
        delete dns_session->second;
        api.dsessions.erase(dns_session);
    }
}
