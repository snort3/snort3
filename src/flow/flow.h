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

// flow.h author Russ Combs <rucombs@cisco.com>

#ifndef FLOW_H
#define FLOW_H

// Flow is the object that captures all the data we know about a session,
// including IP for defragmentation and TCP for desegmentation.  For all
// protocols, it used to track connection status bindings, and inspector
// state.  Inspector state is stored in FlowData, and Flow manages a list
// of FlowData items.

#include <algorithm>
#include <atomic>
#include <bitset>
#include <list>
#include <memory>
#include <string>
#include <sys/time.h>
#include <unordered_map>

#include <daq_common.h>

#include "detection/ips_context_chain.h"
#include "flow/deferred_trust.h"
#include "flow/flow_data.h"
#include "flow/flow_stash.h"
#include "framework/data_bus.h"
#include "framework/decode_data.h"
#include "framework/inspector.h"
#include "protocols/layer.h"
#include "sfip/sf_ip.h"
#include "target_based/snort_protocols.h"
#include "time/clock_defs.h"

#define SSNFLAG_SEEN_CLIENT         0x00000001
#define SSNFLAG_SEEN_SENDER         0x00000001
#define SSNFLAG_SEEN_SERVER         0x00000002
#define SSNFLAG_SEEN_RESPONDER      0x00000002

#define SSNFLAG_ESTABLISHED         0x00000004
#define SSNFLAG_MIDSTREAM           0x00000008 /* picked up midstream */

#define SSNFLAG_ECN_CLIENT_QUERY    0x00000010
#define SSNFLAG_ECN_SERVER_REPLY    0x00000020
#define SSNFLAG_CLIENT_FIN          0x00000040 /* server sent fin */
#define SSNFLAG_SERVER_FIN          0x00000080 /* client sent fin */

#define SSNFLAG_COUNTED_INITIALIZE  0x00000100
#define SSNFLAG_COUNTED_ESTABLISH   0x00000200
#define SSNFLAG_COUNTED_CLOSING     0x00000400
#define SSNFLAG_COUNTED_CLOSED      0x00000800

#define SSNFLAG_TIMEDOUT            0x00001000
#define SSNFLAG_PRUNED              0x00002000
#define SSNFLAG_RESET               0x00004000

#define SSNFLAG_TCP_PSEUDO_EST      0x00008000

#define SSNFLAG_DROP_CLIENT         0x00010000
#define SSNFLAG_DROP_SERVER         0x00020000

#define SSNFLAG_STREAM_ORDER_BAD    0x00100000
#define SSNFLAG_CLIENT_SWAP         0x00200000
#define SSNFLAG_CLIENT_SWAPPED      0x00400000

#define SSNFLAG_PROXIED             0x01000000
#define SSNFLAG_NO_DETECT_TO_CLIENT 0x02000000
#define SSNFLAG_NO_DETECT_TO_SERVER 0x04000000

#define SSNFLAG_ABORT_CLIENT        0x10000000
#define SSNFLAG_ABORT_SERVER        0x20000000

#define SSNFLAG_HARD_EXPIRATION     0x40000000
#define SSNFLAG_KEEP_FLOW           0x80000000

#define SSNFLAG_NONE                0x00000000 /* nothing, an MT bag of chips */

#define SSNFLAG_SEEN_BOTH (SSNFLAG_SEEN_SERVER | SSNFLAG_SEEN_CLIENT)
#define SSNFLAG_BLOCK (SSNFLAG_DROP_CLIENT|SSNFLAG_DROP_SERVER)

#define STREAM_STATE_NONE              0x0000
#define STREAM_STATE_ESTABLISHED       0x0001
#define STREAM_STATE_DROP_CLIENT       0x0002
#define STREAM_STATE_DROP_SERVER       0x0004
#define STREAM_STATE_MIDSTREAM         0x0008
#define STREAM_STATE_TIMEDOUT          0x0010
#define STREAM_STATE_UNREACH           0x0020
#define STREAM_STATE_CLOSED            0x0040
#define STREAM_STATE_BLOCK_PENDING     0x0080
#define STREAM_STATE_RELEASING         0x0100

class Continuation;
class BitOp;
class Session;

namespace snort
{
class FlowHAState;
struct FlowKey;
struct Packet;

typedef void (* StreamAppDataFree)(void*);

struct FilteringState
{
    uint8_t generation_id = 0;
    bool matched = false;

    void clear()
    {
        generation_id = 0;
        matched = false;
    }

    bool was_checked(uint8_t id) const
    {
        return generation_id and (generation_id == id);
    }

    void set_matched(uint8_t id, bool match)
    {
        generation_id = id;
        matched = match;
    }
};

struct FlowStats
{
    uint64_t client_pkts;
    uint64_t server_pkts;
    uint64_t client_bytes;
    uint64_t server_bytes;
    struct timeval start_time;
    uint64_t total_flow_latency;
    uint64_t total_rule_latency;
};

struct LwState
{
    uint32_t session_flags;

    int16_t ipprotocol;
    SnortProtocolId snort_protocol_id;

    char direction;
    char ignore_direction;
};

class Inspector;

// this struct is organized by member size for compactness
class SO_PUBLIC Flow
{
public:
    enum class FlowState : uint8_t
    {
        SETUP = 0,
        INSPECT,
        BLOCK,
        RESET,
        ALLOW
    };
    Flow();
    virtual ~Flow();

    Flow(const Flow&) = delete;
    Flow& operator=(const Flow&) = delete;

    void init(PktType);

    void flush(bool do_cleanup = true);
    void reset(bool do_cleanup = true);
    void restart(bool dump_flow_data = true);
    void restart(Packet& packet, bool dump_flow_data = true);
    void clear(bool dump_flow_data = true);

    void set_flow_data(FlowData* fd)
    {
        assert(fd);
        flow_data.set(fd);
    }
    FlowData* get_flow_data(unsigned id) const
    { return flow_data.get(id); }
    void free_flow_data(unsigned id)
    { flow_data.erase(id); }
    void free_flow_data(const FlowData* fd)
    {
        if ( fd )
            flow_data.erase(fd->get_id());
    }
    void free_flow_data();

    // Interest is shared by consumers and remains active through cleanup.
    // Full FlowData removal clears it; retaining FlowData preserves it.
    void request_inspector_event_notifications()
    { flags.trigger_inspector_event = true; }

    bool inspector_event_notifications_requested() const
    { return flags.trigger_inspector_event; }

    void call_handlers(Packet* p,
        FlowDataStore::FlowDataHandlerType handler_type = FlowDataStore::HANDLER_RETRANSMIT) const
    {
        flow_data.call_handlers(p, handler_type);
    }

    void markup_packet_flags(Packet*);
    void set_client_initiate(Packet*);
    void set_direction(Packet*);
    void set_expire(const Packet*, uint64_t timeout);
    bool expired(const Packet*) const;
    void set_ttl(Packet*, bool client);
    void set_mpls_layer_per_dir(const Packet*);
    Layer* get_mpls_layer_per_dir(bool);
    void swap_roles();
    void set_service(Packet*, const char* new_service);

    template<typename T>
    bool get_attr(const std::string& attr_key, T& val) const
    { return stash.get(attr_key, val); }
    template<typename T>
    void set_attr(const std::string& attr_key, T& val)
    { stash.store(attr_key, val); }
    void set_attr(const std::string& attr_key, const std::string& val)
    { stash.store(attr_key, val); }
    void set_attr(const std::string& attr_key, StashGenericObject* val)
    { stash.store(attr_key, val); }
    bool set_attr(const snort::SfIp& ip, const SnortConfig* sc = nullptr)
    { return stash.store(ip, sc); }
    const std::list<SfIp>* get_aux_ip_list() const
    { return stash.get_aux_ip_list(); }

    void add_mem(size_t bytes)
    {
        mem_bytes += bytes;
        if (mem_bytes > peak_mem_bytes)
            peak_mem_bytes = mem_bytes;
    }
    void sub_mem(size_t bytes)
    {
        // under-subtraction is two-tier by design; see flow/dev_notes.txt
        assert(bytes + sizeof(Flow) <= mem_bytes);
        mem_bytes -= (bytes <= mem_bytes) ? bytes : mem_bytes;
    }
    size_t get_mem_usage() const { return mem_bytes; }
    size_t get_peak_mem_usage() const { return peak_mem_bytes; }
    void reset_peak_mem_usage() { peak_mem_bytes = mem_bytes; }

    uint32_t update_session_flags(uint32_t ssn_flags)
    { return ssn_state.session_flags = ssn_flags; }

    uint32_t set_session_flags(uint32_t ssn_flags)
    { return ssn_state.session_flags |= ssn_flags; }

    uint32_t get_session_flags() const
    { return ssn_state.session_flags; }

    uint32_t clear_session_flags(uint32_t ssn_flags)
    { return ssn_state.session_flags &= ~ssn_flags; }

    void update_uni_candidacy(uint32_t prev_session_flags);

    uint32_t clear_session_state(uint32_t state_mask)
    { return session_state &= ~state_mask; }

    void set_to_client_detection(bool enable);
    void set_to_server_detection(bool enable);

    // cppcheck-suppress unusedFunction ; installed Flow API accessor
    int get_ignore_direction() const
    { return ssn_state.ignore_direction; }

    int set_ignore_direction(char ignore_direction)
    {
        ssn_state.ignore_direction = ignore_direction;
        return ssn_state.ignore_direction;
    }

    bool two_way_traffic() const
    { return (ssn_state.session_flags & SSNFLAG_SEEN_BOTH) == SSNFLAG_SEEN_BOTH; }

    bool is_pdu_inorder(uint8_t dir) const;

    bool is_direction_aborted(bool from_client) const;

    void set_proxied()
    { ssn_state.session_flags |= SSNFLAG_PROXIED; }

    bool is_proxied() const
    { return (ssn_state.session_flags & SSNFLAG_PROXIED) != 0; }

    bool is_stream() const
    { return pkt_type == PktType::TCP or pkt_type == PktType::USER; }

    void block()
    { set_block_flags(SSNFLAG_BLOCK); }

    void set_block_flags(uint32_t drop_flags);

    bool was_blocked() const
    { return (ssn_state.session_flags & SSNFLAG_BLOCK) != 0; }

    bool full_inspection() const
    { return (flow_state <= FlowState::INSPECT) and !is_inspection_disabled(); }

    void set_state(FlowState fs)
    {
        flow_state = fs;
        if (fs > FlowState::INSPECT)
        {
            inspected_packet_count = std::min(flowstats.client_pkts + flowstats.server_pkts, static_cast<uint64_t>(UINT16_MAX));
        }
    }

    void set_client(Inspector* ins)
    {
        if (ssn_client)
            ssn_client->rem_ref();
        ssn_client = ins;
        if (ssn_client)
            ssn_client->add_ref();
    }

    void set_server(Inspector* ins)
    {
        if (ssn_server)
            ssn_server->rem_ref();
        ssn_server = ins;
        if (ssn_server)
            ssn_server->add_ref();
    }

    void set_clouseau(Inspector* ins)
    {
        if (clouseau)
            clouseau->rem_ref();
        clouseau = ins;
        clouseau->add_ref();
    }

    void clear_clouseau()
    {
        clouseau->rem_ref();
        clouseau = nullptr;
    }

    bool searching_for_service()
    {
        return clouseau != nullptr;
    }

    void set_gadget(Inspector* ins)
    {
        if (gadget)
        {
            pin_survivor_flow_data(*gadget);
            release_gadget();
        }
        gadget = ins;
        if (gadget)
            gadget->add_ref();
    }

    void clear_gadget()
    {
        if (gadget)
            pin_survivor_flow_data(*gadget);
        release_gadget();
        if (assistant_gadget != nullptr)
            clear_assistant_gadget();
    }

    void set_assistant_gadget(Inspector* ins)
    {
        if (assistant_gadget)
            assistant_gadget->rem_ref();
        assistant_gadget = ins;
        assistant_gadget->add_ref();
    }

    void clear_assistant_gadget()
    {
        assistant_gadget->rem_ref();
        assistant_gadget = nullptr;
    }

    void set_data(Inspector* pd)
    {
        if (data)
            data->rem_ref();
        data = pd;
        data->add_ref();
    }

    void clear_data()
    {
        data->rem_ref();
        data = nullptr;
    }

    virtual void disable_inspection()
    { flags.disable_inspect = true; }

    bool is_inspection_disabled() const
    { return flags.disable_inspect; }

    bool is_suspended() const
    { return context_chain.front(); }

    void set_default_session_timeout(uint32_t dst, bool force)
    {
        if (force || (default_session_timeout == 0))
            default_session_timeout = dst;
    }

    void set_hard_expiration()
    { ssn_state.session_flags |= SSNFLAG_HARD_EXPIRATION; }

    bool is_hard_expiration() const
    { return (ssn_state.session_flags & SSNFLAG_HARD_EXPIRATION) != 0; }

    void set_deferred_trust(unsigned mod_id, bool on)
    { deferred_trust.set_deferred_trust(mod_id, on); }

    bool cannot_trust() const
    { return deferred_trust.is_active(); }

    bool try_trust()
    { return deferred_trust.try_trust(); }

    void stop_deferring_trust()
    { deferred_trust.clear(); }

    void finalize_trust(Active& active)
    {
        deferred_trust.finalize(active);
    }

    void trust();

    // cppcheck-suppress unusedFunction ; installed Flow API accessor
    bool trust_is_deferred() const
    { return deferred_trust.is_deferred(); }

    void set_idle_timeout(unsigned timeout)
    { idle_timeout = timeout; }

    uint16_t get_inspected_packet_count() const
    {
        return inspected_packet_count ? inspected_packet_count
                                      : (std::min(flowstats.client_pkts + flowstats.server_pkts, static_cast<uint64_t>(UINT16_MAX)));
    }

    void add_inspection_duration(const uint64_t& duration)
    {
        if (inspected_packet_count != 0)
            return;

        inspection_duration += duration;
    }

    uint64_t get_inspection_duration() const
    {
#ifdef USE_TSC_CLOCK
        return clock_usecs(inspection_duration.load());
#else
        return inspection_duration.load();
#endif
    }

    uint64_t fetch_add_inspection_duration();

    bool handle_allowlist();

protected:
    static void delete_mpls_layer(Layer* mpls_layer)
    {
        if ( mpls_layer )
        {
            if ( mpls_layer->length )
                delete[] mpls_layer->start;
            delete mpls_layer;
        }
    }
    DeferredTrust deferred_trust;
    // owner passed at construction so accounting never null-checks; here rather
    // than in the ctor to keep Flow default-constructible for test stubs
    FlowStash stash{this};
    FlowDataStore flow_data{this};

public:  // FIXIT-M privatize if possible
    // fields are organized by initialization and size to minimize
    // void space

    const FlowKey* key = nullptr;
    BitOp* bitop = nullptr;
    FlowHAState* ha_state = nullptr;

    // these fields are always set; not zeroed
    Flow* prev = nullptr;
    Flow* next = nullptr;
    Session* session = nullptr;
    Inspector* ssn_client = nullptr;
    Inspector* ssn_server = nullptr;
    Continuation* ips_cont = nullptr;

    long last_data_seen = 0;
    Layer* mpls_client = nullptr;
    Layer* mpls_server = nullptr;

    IpsContextChain context_chain;
    FlowStats flowstats = {};
    class StreamFlowIntf* stream_intf = nullptr;

    SfIp client_ip = {};
    SfIp server_ip = {};

    LwState ssn_state = {};
    LwState previous_ssn_state = {};

    Inspector* clouseau = nullptr;  // service identifier
    Inspector* gadget = nullptr;    // service handler
    Inspector* assistant_gadget = nullptr;
    Inspector* data = nullptr;
    const char* service = nullptr;

    uint64_t expire_time = 0;

    std::bitset<64> data_log_filtering_state;

    FilteringState filtering_state;

    DAQ_Verdict last_verdict = MAX_DAQ_VERDICT;

    unsigned network_policy_id = 0;
    struct timeval prev_packet_time = {0, 0};

    unsigned inspection_policy_id = 0;
    unsigned ips_policy_id = 0;
    unsigned reload_id = 0;
    uint32_t default_session_timeout = 0;
    uint32_t idle_timeout = 0;
    uint32_t flow_id = 0;           // Flow ID value provided from the DAQ module or underlying hardware.

    struct
    {
        bool client_initiated : 1;  // Set if the first packet on the flow was from the side that is
                                    // currently considered to be the client
        bool key_is_reversed : 1; // The _l members are the destinations
        bool app_direction_swapped : 1; // Packet direction swapped from application perspective
        bool disable_inspect : 1;
        bool trigger_detained_packet_event : 1;
        bool trigger_finalize_event : 1;
        bool use_direct_inject : 1;
        bool data_decrypted : 1;    // indicate data in current flow is decrypted TLS application data
        bool snort_proto_id_set_by_ha : 1;
        bool efd_flow : 1;  // Indicate that current flow is an elephant flow
        bool svc_event_generated : 1; // Set if FLOW_NO_SERVICE_EVENT was generated for this flow
        bool retry_queued : 1; // Set if a packet was queued for retry for this flow
        bool ha_flow : 1; // Set if this flow was created by an HA message
        bool disable_reassembly_by_ips : 1; // Set if IPS has disabled reassembly for this flow
        bool ips_block_event_suppressed : 1; // Set if event filters have suppressed a block ips event
        bool ips_wblock_event_suppressed : 1; // set if event filters have suppressed a would block/drop ips event
        bool ips_pblock_event_suppressed : 1; // set if event filters have suppressed a partial block ips event
        bool binder_action_allow : 1;
        bool binder_action_block : 1;
        bool in_allowlist : 1; // Set if the flow is in the allowlist
        bool allowed_on_excess : 1; // Set if the flow is allowed on excess
        bool do_not_decrypt :1; //set when decided to not to decrypt
        bool trigger_inspector_event : 1; // A consumer requested rule-independent inspector events
    } flags = {};

    int32_t client_intf = 0;
    int32_t server_intf = 0;

    int16_t client_group = 0;
    int16_t server_group = 0;

    uint16_t client_port = 0;
    uint16_t server_port = 0;

    uint16_t ssn_policy = 0;
    uint16_t session_state = 0;

    uint8_t ip_proto = 0;
    PktType pkt_type = PktType::NONE; // ^^

    uint8_t inner_client_ttl = 0;
    uint8_t inner_server_ttl = 0;
    uint8_t outer_client_ttl = 0;
    uint8_t outer_server_ttl = 0;

    uint8_t response_count = 0;
    uint8_t dump_code = 0;

    FlowState flow_state = FlowState::SETUP;

private:
    void clean();
    void pin_survivor_flow_data(Inspector&);
    void release_gadget();
    std::atomic_ullong inspection_duration{0};
    uint16_t inspected_packet_count{0};
    // baseline seeded here so it precedes stash/flow_data construction under
    // any Flow::Flow()
    size_t mem_bytes = sizeof(Flow);
    size_t peak_mem_bytes = sizeof(Flow);

public:
    uint64_t connection_id = 0;     // Connection ID value provided from a plugin.
};

inline void Flow::set_to_client_detection(bool enable)
{
    if ( enable )
        ssn_state.session_flags &= ~SSNFLAG_NO_DETECT_TO_CLIENT;
    else
        ssn_state.session_flags |= SSNFLAG_NO_DETECT_TO_CLIENT;
}

inline void Flow::set_to_server_detection(bool enable)
{
    if ( enable )
        ssn_state.session_flags &= ~SSNFLAG_NO_DETECT_TO_SERVER;
    else
        ssn_state.session_flags |= SSNFLAG_NO_DETECT_TO_SERVER;
}
}

#endif
