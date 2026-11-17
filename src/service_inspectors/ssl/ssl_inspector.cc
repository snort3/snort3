//--------------------------------------------------------------------------
// Copyright (C) 2015-2026 Cisco and/or its affiliates. All rights reserved.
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
//

// SSL inspector

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "ssl_inspector.h"

#include <memory>
#include <string>

#include "detection/detection_engine.h"
#include "log/messages.h"
#include "profiler/profiler.h"
#include "protocols/packet.h"
#include "protocols/ssl.h"
#include "pub_sub/finalize_packet_event.h"
#include "pub_sub/opportunistic_tls_event.h"
#include "stream/stream.h"
#include "stream/stream_splitter.h"
#include "trace/trace_api.h"

#include "ssl_module.h"
#include "ssl_splitter.h"

#include "utils/util.h"

using namespace snort;

#define SSLPP_ENCRYPTED_FLAGS \
    (SSL_HS_SDONE_FLAG | SSL_CLIENT_KEYX_FLAG | \
    SSL_CAPP_FLAG | SSL_SAPP_FLAG)
#define SSLPP_ENCRYPTED_FLAGS2 \
    (SSL_HS_SDONE_FLAG | SSL_CHANGE_CIPHER_FLAG | \
    SSL_CAPP_FLAG | SSL_SAPP_FLAG)
// TLS 1.3 never sends a cleartext ServerHelloDone or ClientKeyExchange (the
// entire post-ServerHello handshake is encrypted), so SSLPP_ENCRYPTED_FLAGS
// and SSLPP_ENCRYPTED_FLAGS2 above can never be satisfied for this version.
#define SSLPP_ENCRYPTED_FLAGS_TLS13 \
    (SSL_CAPP_FLAG | SSL_SAPP_FLAG)
#define SSL_TLS1_3_VERSION 0x0304

THREAD_LOCAL ProfileStats sslPerfStats;
THREAD_LOCAL SslStats sslstats;

static unsigned pub_id = 0;

const PegInfo ssl_peg_names[] =
{
    { CountType::SUM, "packets", "total packets processed" },
    { CountType::SUM, "decoded", "ssl packets decoded" },
    { CountType::SUM, "client_hello", "total client hellos" },
    { CountType::SUM, "server_hello", "total server hellos" },
    { CountType::SUM, "certificate", "total ssl certificates" },
    { CountType::SUM, "server_done", "total server done" },
    { CountType::SUM, "client_key_exchange", "total client key exchanges" },
    { CountType::SUM, "server_key_exchange", "total server key exchanges" },
    { CountType::SUM, "change_cipher", "total change cipher records" },
    { CountType::SUM, "finished", "total handshakes finished" },
    { CountType::SUM, "client_application", "total client application records" },
    { CountType::SUM, "server_application", "total server application records" },
    { CountType::SUM, "alert", "total ssl alert records" },
    { CountType::SUM, "unrecognized_records", "total unrecognized records" },
    { CountType::SUM, "handshakes_completed", "total completed ssl handshakes" },
    { CountType::SUM, "bad_handshakes", "total bad handshakes" },
    { CountType::SUM, "sessions_ignored", "total sessions ignore" },
    { CountType::SUM, "detection_disabled", "total detection disabled" },
    { CountType::NOW, "concurrent_sessions", "total concurrent ssl sessions" },
    { CountType::MAX, "max_concurrent_sessions", "maximum concurrent ssl sessions" },

    { CountType::END, nullptr, nullptr }
};

//-------------------------------------------------------------------------
// class stuff
//-------------------------------------------------------------------------
class Ssl : public Inspector
{
public:
    Ssl(SSL_PROTO_CONF*);
    ~Ssl() override;

    void show(const SnortConfig*) const override;
    void eval(Packet*) override;
    bool configure(SnortConfig*) override;

    StreamSplitter* get_splitter(bool c2s) override
    { return new SslSplitter(c2s); }

    const static std::string s_name;

private:
    SSL_PROTO_CONF* config;
};

const std::string Ssl::s_name = "ssl";

int32_t SslMetadataEvent::get_version() const
{
    return tls_connection_data.tls_params.selected_tls_version;
}

const std::string& SslMetadataEvent::get_server_name() const
{
    return tls_connection_data.server_name;
}

int32_t SslMetadataEvent::get_curve() const
{
    return tls_connection_data.tls_params.curve;
}

int32_t SslMetadataEvent::get_cipher() const
{
    return tls_connection_data.tls_params.cipher;
}

const std::string& SslMetadataEvent::get_subject() const
{
    return tls_connection_data.subject_info;
}

const std::string& SslMetadataEvent::get_issuer() const
{
    return tls_connection_data.issuer_info;
}

const std::string& SslMetadataEvent::get_validation_status() const
{
    return validation_status;
}

const std::string& SslMetadataEvent::get_module_identifier() const
{
    return Ssl::s_name;
}

SslFlowData::SslFlowData(const snort::Flow* flow, Inspector* ssl_inspector, const SSLData* previous_ssl_data) 
    : SslBaseFlowData(ssl_inspector), finalize_info(), tls_connection_data(), flow_handle(flow)
{
    if (previous_ssl_data)
        session = *previous_ssl_data;
    else
        memset(&session, 0, sizeof(SSLData));
    sslstats.concurrent_sessions++;
    if(sslstats.max_concurrent_sessions < sslstats.concurrent_sessions)
        sslstats.max_concurrent_sessions = sslstats.concurrent_sessions;
}

SslFlowData::~SslFlowData()
{
    assert(sslstats.concurrent_sessions > 0);
    sslstats.concurrent_sessions--;

    if (!(session.info_flags & SSL_TLS_METADATA_PUBLISHED))
    {
        SslMetadataEvent event(tls_connection_data);
        DataBus::publish(pub_id, SslEventIds::SSL_TLS_METADATA_EVENT, event, const_cast<snort::Flow*>(flow_handle));
    }
}

static SslFlowData* SetNewSSLData(Packet* p, Ssl* inspector, const SSLData* previous_ssl_data = nullptr)
{
    SslFlowData* fd = new SslFlowData(p->flow, inspector, previous_ssl_data);
    p->flow->set_flow_data(fd);
    return fd;
}

static void SSL_UpdateCounts(const uint32_t new_flags)
{
    if (new_flags & SSL_CHANGE_CIPHER_FLAG)
        sslstats.cipher_change++;

    if (new_flags & SSL_ALERT_FLAG)
        sslstats.alerts++;

    if (new_flags & SSL_CLIENT_HELLO_FLAG)
        sslstats.hs_chello++;

    if (new_flags & SSL_SERVER_HELLO_FLAG)
        sslstats.hs_shello++;

    if (new_flags & SSL_CERTIFICATE_FLAG)
        sslstats.hs_cert++;

    if (new_flags & SSL_SERVER_KEYX_FLAG)
        sslstats.hs_skey++;

    if (new_flags & SSL_CLIENT_KEYX_FLAG)
        sslstats.hs_ckey++;

    if (new_flags & SSL_SFINISHED_FLAG)
        sslstats.hs_finished++;

    if (new_flags & SSL_HS_SDONE_FLAG)
        sslstats.hs_sdone++;

    if (new_flags & SSL_SAPP_FLAG)
        sslstats.sapp++;

    if (new_flags & SSL_CAPP_FLAG)
        sslstats.capp++;
}

static inline bool SSLPP_is_encrypted(const SSL_PROTO_CONF* config, uint32_t ssl_flags, Packet* packet,
    int32_t selected_tls_version)
{
    if (config->trustservers)
    {
        if ((ssl_flags & SSL_CAPP_FLAG) || (ssl_flags & SSL_SAPP_FLAG))
            return true;
    }

    if (SSL_IS_CLEAN(ssl_flags))
    {
        bool hs_complete;

        if (selected_tls_version == SSL_TLS1_3_VERSION)
            hs_complete = (ssl_flags & SSLPP_ENCRYPTED_FLAGS_TLS13) == SSLPP_ENCRYPTED_FLAGS_TLS13;
        else
            hs_complete = ((ssl_flags & SSLPP_ENCRYPTED_FLAGS) == SSLPP_ENCRYPTED_FLAGS) ||
                ((ssl_flags & SSLPP_ENCRYPTED_FLAGS2) == SSLPP_ENCRYPTED_FLAGS2);

        if (hs_complete)
        {
            sslstats.completed_hs++;
            return true;
        }
        /* Check if we're either midstream or if packets were missed after the
         *          * connection was established */
        else if ( packet->test_session_flags(SSNFLAG_MIDSTREAM) ||
            (Stream::missed_packets(packet->flow, SSN_DIR_BOTH)))
        {
            if ((ssl_flags & (SSL_CAPP_FLAG | SSL_SAPP_FLAG)) == (SSL_CAPP_FLAG | SSL_SAPP_FLAG))
            {
                return true;
            }
        }
    }

    return false;
}

static inline uint32_t SSLPP_process_alert(
    const SSL_PROTO_CONF*, uint32_t ssn_flags, uint32_t new_flags, Packet* packet, uint32_t info_flags)
{
    ssn_flags |= new_flags;

    /* Check if we've seen a handshake, that this isn't it,
     *      * that the cipher flags is not set, and that we are disabling detection */
    if (SSL_IS_HANDSHAKE(ssn_flags) &&
        !SSL_IS_HANDSHAKE(new_flags) &&
        !(new_flags & SSL_CHANGE_CIPHER_FLAG) &&
        !(new_flags & SSL_HEARTBEAT_SEEN) &&
        info_flags & SSL_ALERT_LVL_FATAL_FLAG)
    {
        DetectionEngine::disable_content(packet);
        sslstats.disabled++;
    }

    /* Need to negate the application flags from the opposing side. */

    if (packet->is_from_client())
        return ssn_flags & ~SSL_SAPP_FLAG;

    else if (packet->is_from_server())
        return ssn_flags & ~SSL_CAPP_FLAG;

    return ssn_flags;
}

static inline uint32_t SSLPP_process_hs(uint32_t ssl_flags, uint32_t new_flags)
{
    if (!SSL_BAD_HS(new_flags))
    {
        ssl_flags |= new_flags & (SSL_CLIENT_HELLO_FLAG |
            SSL_SERVER_HELLO_FLAG |
            SSL_CLIENT_KEYX_FLAG |
            SSL_SFINISHED_FLAG);
    }
    else
    {
        sslstats.bad_handshakes++;
    }

    return ssl_flags;
}

static inline uint32_t SSLPP_process_app(const SSL_PROTO_CONF* config, uint32_t ssn_flags, uint32_t
    new_flags, Packet* packet, int32_t selected_tls_version)
{
    if (SSLPP_is_encrypted(config, ssn_flags | new_flags, packet, selected_tls_version) )
    {
        ssn_flags |= SSL_ENCRYPTED_FLAG;

        // Heartbleed check is disabled. Stop inspection on this session.
        if (!config->max_heartbeat_len)
        {
            Stream::stop_inspection(packet->flow, packet, SSN_DIR_BOTH, -1, 0);
            sslstats.stopped++;
        }
        else if (!(new_flags & SSL_HEARTBEAT_SEEN))
        {
            DetectionEngine::disable_content(packet);
            sslstats.disabled++;
        }
    }

    return ssn_flags | new_flags;
}

static inline void SSLPP_process_other(const SSL_PROTO_CONF* config, SSLData* sd, uint32_t new_flags,
    Packet* packet)
{
    /* Encrypted SSLv2 will appear unrecognizable.  Check if the handshake was
     *      * seen and stop inspecting if so. */
    /* Check for an existing handshake from both sides */
    if ((sd->ssn_flags & SSL_VER_SSLV2_FLAG) &&
        SSL_IS_CHELLO(sd->ssn_flags) && SSL_IS_SHELLO(sd->ssn_flags) &&
        !(new_flags & SSL_CHANGE_CIPHER_FLAG) &&
        !(new_flags & SSL_HEARTBEAT_SEEN))
    {
        sd->ssn_flags |= SSL_ENCRYPTED_FLAG | new_flags;

        if (!config->max_heartbeat_len)
        {
            Stream::stop_inspection(packet->flow, packet, SSN_DIR_BOTH, -1, 0);
        }
        else if (!(new_flags & SSL_HEARTBEAT_SEEN))
        {
            DetectionEngine::disable_content(packet);
            sslstats.disabled++;
        }
    }
    else
    {
        sslstats.unrecognized++;

        /* Special handling for SSLv2 */
        if (new_flags & SSL_VER_SSLV2_FLAG)
            sd->ssn_flags |= new_flags;

        if (new_flags & SSL_UNKNOWN_FLAG)
            sd->ssn_flags |= new_flags;
    }
}

// Analyzes SSL packets for anomalies/exploits.

static void snort_ssl(const SSL_PROTO_CONF* config, Packet* p, Ssl* inspector)
{
    Profile profile(sslPerfStats);

    /* Attempt to get a previously allocated SSL block. */
    SslBaseFlowData* base_fd = static_cast<SslBaseFlowData*>(p->flow->get_flow_data(SslFlowData::get_ssl_inspector_id()));
    SslFlowData* fd = nullptr;
    if (base_fd == nullptr)
    {
        /* Check the stream session. If it does not currently
         * have our SSL data-block attached, create one.
         */
        base_fd = fd = SetNewSSLData(p, inspector);

        if ( !fd )
            // Could not get/create the session data for this packet.
            return;
    }
    else if (base_fd->get_handler() == inspector)
    {
        fd = static_cast<SslFlowData*>(base_fd);
    }
    else
    {
        SSLData tmp_ssl_data = base_fd->get_session();
        p->flow->free_flow_data(base_fd);
        base_fd = fd = SetNewSSLData(p, inspector, &tmp_ssl_data);
        if ( !fd )
            return;
    }

    SSLData& sd = base_fd->get_session();

    SSL_CLEAR_TEMPORARY_FLAGS(sd.ssn_flags);

    uint8_t dir = (p->is_from_server()) ? 1 : 0;
    uint8_t index = (p->packet_flags & PKT_REBUILT_STREAM) ? 2 : 0;

    uint8_t alert_flags = 0;
    uint32_t info_flags = 0;
    SSLV3ClientHelloData client_hello_data;
    SSLV3ServerCertData server_cert;

    // RFC 8446 D.4: a middlebox-compatible TLS 1.3 client offering early data
    // sends a dummy ChangeCipherSpec immediately after its ClientHello, i.e.
    // before the server's ServerHello. No other SSL/TLS version allows a CCS
    // before ServerHello, so until ServerHello has been seen, don't let that
    // client CCS make SSL_decode_v3() skip the server's cleartext ServerHello
    // (which carries the negotiated version). Once ServerHello is seen the
    // shared CCS gate applies as before.
    uint32_t prev_flags = sd.ssn_flags;
    if (dir == 1 and SSL_IS_CHELLO(sd.ssn_flags) and !SSL_IS_SHELLO(sd.ssn_flags))
        prev_flags &= ~SSL_CHANGE_CIPHER_FLAG;

    uint32_t new_flags = SSL_decode(p->data, (int)p->dsize, p->packet_flags, prev_flags,
        &alert_flags, &(sd.partial_rec_len[dir+index]), config->max_heartbeat_len, &info_flags, &client_hello_data,
        &server_cert, &fd->get_tls_connection_data().tls_params);
    sd.info_flags |= info_flags;

    if (new_flags & SSL_CERTIFICATE_FLAG)
        fd->get_tls_connection_data().process(server_cert);

    if (new_flags & SSL_CLIENT_HELLO_FLAG)
        fd->get_tls_connection_data().process(client_hello_data);

    if (((new_flags & SSL_TLS_METADATA_FINISH_PACKET) or (fd->get_tls_connection_data().tls_params.selected_tls_version == SSL_TLS1_3_VERSION))
        and !(sd.info_flags & SSL_TLS_METADATA_PUBLISHED))
    {
        SslMetadataEvent event(fd->get_tls_connection_data());
        DataBus::publish(pub_id, SslEventIds::SSL_TLS_METADATA_EVENT, event, p->flow);
        sd.info_flags |= SSL_TLS_METADATA_PUBLISHED;
    }

    if (client_hello_data.host_name != nullptr)
    {
        SslClientHelloEvent event(client_hello_data.host_name, p);
        DataBus::publish(pub_id, SslEventIds::CHELLO_SERVER_NAME, event);
    }
    else if (SSL_IS_CHELLO(new_flags))
    {
        SslClientHelloEvent event("", p);
        DataBus::publish(pub_id, SslEventIds::CHELLO_SERVER_NAME, event);
    }

    if(alert_flags & SSL_ALERT_CHELLO_MULTIPLE_RECORDS)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_CHELLO_MULTI_RECORDS);
    }

    if (server_cert.common_name != nullptr)
    {
        SslServerCommonNameEvent event(server_cert.common_name, p);
        DataBus::publish(pub_id, SslEventIds::SERVER_COMMON_NAME, event);
    }

    if(alert_flags & SSL_ALERT_CERT_MULTIPLE_RECORDS)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_CERT_MULTI_RECORDS);
    }

    if (alert_flags & SSL_ALERT_CHELLO_EMBEDDED_NULL_FIELD)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_CHELLO_EMBEDDED_NULL);
    }

    if (alert_flags & SSL_ALERT_CERT_EMBEDDED_NULL_FIELD)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_CERT_EMBEDDED_NULL);
    }

    if (alert_flags & SSL_ALERT_HEARTBLEED_REQUEST)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_HB_REQUEST);
    }
    else if (alert_flags & SSL_ALERT_HEARTBLEED_RESPONSE)
    {
        DetectionEngine::queue_event(GID_SSL, SSL_ALERT_HB_RESPONSE);
    }
    else if (alert_flags & SSL_ALERT_HEARTBLEED_UNKNOWN)
    {
        if (!dir)
        {
            DetectionEngine::queue_event(GID_SSL, SSL_ALERT_HB_REQUEST);
        }
        else
        {
            DetectionEngine::queue_event(GID_SSL, SSL_ALERT_HB_RESPONSE);
        }
    }
    if (sd.ssn_flags & SSL_ENCRYPTED_FLAG )
    {
        sslstats.decoded++;

        SSL_UpdateCounts(new_flags);

        if (!(new_flags & SSL_HEARTBEAT_SEEN))
        {
            DetectionEngine::disable_content(p);
            sslstats.disabled++;
        }

        sd.ssn_flags |= new_flags;

        return;
    }

// If the client used an SSLv2 ClientHello with an SSLv3/TLS version and
// the server replied with an SSLv3/TLS ServerHello, remove the backward
// compatibility flag and the SSLv2 flag since this session will continue
// as SSLv3/TLS.

    if ((sd.ssn_flags & SSL_V3_BACK_COMPAT_V2) && SSL_V3_SERVER_HELLO(new_flags))
        sd.ssn_flags &= ~(SSL_VER_SSLV2_FLAG|SSL_V3_BACK_COMPAT_V2);

    if ( (SSL_IS_CHELLO(new_flags) && SSL_IS_CHELLO(sd.ssn_flags) && SSL_IS_SHELLO(sd.ssn_flags) )
            || (SSL_IS_CHELLO(new_flags) && SSL_IS_SHELLO(sd.ssn_flags) ))
    {
        DetectionEngine::queue_event(GID_SSL, SSL_INVALID_CLIENT_HELLO);
    }
    else if (!(config->trustservers))
    {
        if ( (SSL_IS_SHELLO(new_flags) && !SSL_IS_CHELLO(sd.ssn_flags) ))
        {
            if (!(Stream::missed_packets(p->flow, SSN_DIR_FROM_CLIENT)))
                DetectionEngine::queue_event(GID_SSL, SSL_INVALID_SERVER_HELLO);
        }
    }

    sslstats.decoded++;

    SSL_UpdateCounts(new_flags);

    /* Note, there can be multiple record types in each SSL packet.
     *      * Processing them in this order is intentional.  If there is an
     *           * Alert, we don't care about the other records */

    if (SSL_IS_ALERT(new_flags))
    {
        sd.ssn_flags = SSLPP_process_alert(config, sd.ssn_flags, new_flags, p, info_flags);
    }
    else if (SSL_IS_HANDSHAKE(new_flags))
    {
        sd.ssn_flags = SSLPP_process_hs(sd.ssn_flags, new_flags);
    }
    else if (SSL_IS_APP(new_flags))
    {
        sd.ssn_flags = SSLPP_process_app(config, sd.ssn_flags, new_flags, p,
            fd->get_tls_connection_data().tls_params.selected_tls_version);
    }
    else if (SSL_IS_CHANGE_CIPHER(new_flags))
    {
        /* If the 'change cipher spec' and 'encrypted handshake message' flags come in separate subsequent packets,
         * the encrypted handshake message is inspected, and attempts to process some random type and it fails.
         * To avoid this situation, update the 'change cipher spec' flag in the session to skip processing
         * the encrypted handshake message.*/
        sd.ssn_flags |= SSL_CHANGE_CIPHER_FLAG;
    }
    else
    {
        /* Different record type that we don't care about.
         *          * Either it's a 'change cipher spec' or we failed to recognize the
         *                   * record type.  Do not update session data */
        SSLPP_process_other(config, &sd, new_flags, p);

        /* Application data is updated inside of SSLPP_process_other */

        return;
    }

    sd.ssn_flags |= new_flags;
}

class SslStartTlsEventtHandler : public DataHandler
{
public:
    SslStartTlsEventtHandler(Inspector* ssl_inspector) : DataHandler(Ssl::s_name.c_str()), ssl_inspector(ssl_inspector) { }

    void handle(DataEvent&, Flow* flow) override
    {
        SslFlowData* fd = new SslFlowData(flow, ssl_inspector);
        fd->finalize_info.orig_flag = flow->flags.trigger_finalize_event;
        fd->finalize_info.switch_in = true;
        flow->set_flow_data(fd);
        flow->flags.trigger_finalize_event = true;
    }

    private:
    Inspector* ssl_inspector;
};

class SslFinalizePacketHandler : public DataHandler
{
public:
    SslFinalizePacketHandler(Inspector* ssl_inspector) : DataHandler(Ssl::s_name.c_str()), ssl_inspector(ssl_inspector) {}

    void handle(DataEvent& e, Flow*) override
    {
        const auto& fp_event = static_cast<const FinalizePacketEvent&>(e);
        const Packet* pkt = fp_event.get_packet();
        SslBaseFlowData* base_fd = static_cast<SslBaseFlowData*>(
            pkt->flow->get_flow_data(SslBaseFlowData::get_ssl_inspector_id()));
        SslFlowData* fd = (base_fd and base_fd->get_handler() == ssl_inspector) ? static_cast<SslFlowData*>(base_fd) : nullptr;
        if (fd and fd->finalize_info.switch_in)
        {
            pkt->flow->flags.trigger_finalize_event = fd->finalize_info.orig_flag;
            fd->finalize_info.switch_in = false;
            pkt->flow->set_proxied();
            pkt->flow->set_service(const_cast<Packet*>(pkt), Ssl::s_name.c_str());
        }
    }

    private:
    Inspector* ssl_inspector;
};

Ssl::Ssl(SSL_PROTO_CONF* pc)
{
    config = pc;
}

Ssl::~Ssl()
{
    if ( config )
        delete config;
}

void Ssl::show(const SnortConfig*) const
{
    if ( !config )
        return;

    ConfigLogger::log_flag("trust_servers", config->trustservers);
    ConfigLogger::log_value("max_heartbeat_length", config->max_heartbeat_len);
}

void Ssl::eval(Packet* p)
{
    // precondition - what we registered for
    assert(p->has_tcp_data());
    assert(p->flow);

    sslstats.packets++;
    snort_ssl(config, p, this);
}

bool Ssl::configure(SnortConfig*)
{
    if ( !pub_id )
        pub_id = DataBus::get_id(ssl_pub_key);

    DataBus::subscribe(intrinsic_pub_key, IntrinsicEventIds::FINALIZE_PACKET, new SslFinalizePacketHandler(this));
    DataBus::subscribe(intrinsic_pub_key, IntrinsicEventIds::OPPORTUNISTIC_TLS, new SslStartTlsEventtHandler(this));
    return true;
}

//-------------------------------------------------------------------------
// api stuff
//-------------------------------------------------------------------------

static Module* mod_ctor()
{ return new SslModule; }

static void mod_dtor(Module* m)
{ delete m; }

static void ssl_init()
{
    SslFlowData::init();
}

static Inspector* ssl_ctor(Module* m)
{
    SslModule* mod = static_cast<SslModule*>(m);
    return new Ssl(mod->get_data());
}

static void ssl_dtor(Inspector* p)
{
    delete p;
}

const InspectApi ssl_api =
{
    {
        PT_INSPECTOR,
        sizeof(InspectApi),
        INSAPI_VERSION,
        0,
        PLUGIN_SO_RELOAD,
        API_OPTIONS,
        SSL_NAME,
        SSL_HELP,
        mod_ctor,
        mod_dtor
    },
    IT_SERVICE,
    PROTO_BIT__PDU,
    nullptr, // buffers
    Ssl::s_name.c_str(),
    ssl_init,
    nullptr, // pterm
    nullptr, // tinit
    nullptr, // tterm
    ssl_ctor,
    ssl_dtor,
    nullptr, // ssn
    nullptr  // reset
};

extern const BaseApi* ips_ssl_state;
extern const BaseApi* ips_ssl_version;

#ifdef BUILDING_SO
SO_PUBLIC const BaseApi* snort_plugins[] =
#else
const BaseApi* sin_ssl[] =
#endif
{
    &ssl_api.base,
    ips_ssl_state,
    ips_ssl_version,
    nullptr
};
