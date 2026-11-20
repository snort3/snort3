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

// tcp_stream_tracker.h author davis mcpherson <davmcphe@cisco.com>
// Created on: Jun 24, 2015

#ifndef TCP_STREAM_TRACKER_H
#define TCP_STREAM_TRACKER_H

#include <cstdint>
#include <list>

#include "tcp_alerts.h"
#include "tcp_defs.h"
#include "tcp_module.h"
#include "tcp_normalizers.h"
#include "tcp_reassembler.h"
#include "tcp_reassembly_segments.h"
#include "tcp_segment_node.h"
#include "tcp_segment_descriptor.h"

extern const char* tcp_state_names[];
extern const char* tcp_event_names[];

namespace snort
{
struct Packet;
}

class HeldPacket;
class TcpSession;

enum FinSeqNumStatus : uint8_t { FIN_NOT_SEEN, FIN_WITH_SEQ_SEEN, FIN_WITH_SEQ_ACKED };
enum ValidSeqStatus : uint8_t { VALID, LEFT_INVALID, RIGHT_INVALID };

class TcpStreamTracker
{
public:
    enum TcpState : uint8_t
    {
        TCP_LISTEN,
        TCP_SYN_SENT,
        TCP_SYN_RECV,
        TCP_ESTABLISHED,
        TCP_MID_STREAM_SENT,
        TCP_MID_STREAM_RECV,
        TCP_FIN_WAIT1,
        TCP_FIN_WAIT2,
        TCP_CLOSE_WAIT,
        TCP_CLOSING,
        TCP_LAST_ACK,
        TCP_TIME_WAIT,
        TCP_CLOSED,
        TCP_STATE_NONE,
        TCP_MAX_STATES
    };

    enum TcpEvent : uint8_t
    {
        TCP_SYN_SENT_EVENT,
        TCP_SYN_ACK_SENT_EVENT,
        TCP_ACK_SENT_EVENT,
        TCP_DATA_SEG_SENT_EVENT,
        TCP_FIN_SENT_EVENT,
        TCP_RST_SENT_EVENT,
        TCP_NO_FLAGS_EVENT,
        TCP_SYN_RECV_EVENT,
        TCP_SYN_ACK_RECV_EVENT,
        TCP_ACK_RECV_EVENT,
        TCP_DATA_SEG_RECV_EVENT,
        TCP_FIN_RECV_EVENT,
        TCP_RST_RECV_EVENT,
        TCP_MAX_EVENTS
    };

    enum PacketOrder : uint8_t { OUT_OF_SEQUENCE, IN_SEQUENCE, NONE };

    TcpStreamTracker(bool client);
    ~TcpStreamTracker();

    void reset();
    void clear_tracker(snort::Flow*, snort::Packet*, bool flush_segments, bool restart);

    void update_stream_order(const TcpSegmentDescriptor&, bool aligned);

    void fallback();
    void purge_queue_and_fallback(TcpSegmentDescriptor&, const char* limit);

    bool is_client_tracker() const
    { return client_tracker; }

    bool is_server_tracker() const
    { return !client_tracker; }

    TcpState get_tcp_state() const
    { return tcp_state; }

    void set_tcp_state(TcpState state)
    { tcp_state = state; }

    TcpEvent get_tcp_event() const
    { return tcp_event; }

    TcpEvent set_tcp_event(const TcpSegmentDescriptor&);

    void set_tcp_event(TcpEvent event)
    { tcp_event = event; }

    uint32_t get_rcv_nxt() const
    { return rcv_nxt; }

    void set_rcv_nxt(uint32_t value)
    { rcv_nxt = value; }

    uint32_t get_rcv_wnd() const
    { return rcv_wnd; }

    void set_rcv_wnd(uint32_t value)
    {
        rcv_wnd = value;
        tf_flags |= TF_RCV_WND_SEEN;
    }

    bool has_rcv_wnd() const
    { return tf_flags & TF_RCV_WND_SEEN; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    uint16_t get_rcv_up() const
    { return rcv_up; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_rcv_up(uint16_t value)
    { rcv_up = value; }

    uint32_t get_irs() const
    { return irs; }

    void set_irs(uint32_t value)
    { irs = value; snd_wl1 = value; snd_wl2 = 0; }

    uint32_t get_snd_una() const
    { return snd_una; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_snd_una(uint32_t value)
    { snd_una = value; }

    uint32_t get_snd_nxt() const
    { return snd_nxt; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_snd_nxt(uint32_t value)
    { snd_nxt = value; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    uint16_t get_snd_up() const
    { return snd_up; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_snd_up(uint16_t value)
    { snd_up = value; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    uint32_t get_snd_wl1() const
    { return snd_wl1; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_snd_wl1(uint32_t value)
    { snd_wl1 = value; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    uint32_t get_snd_wl2() const
    { return snd_wl2; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_snd_wl2(uint32_t value)
    { snd_wl2 = value; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    uint32_t get_snd_wnd() const
    { return snd_wnd; }

    void set_snd_wnd(uint32_t value)
    { snd_wnd = value; }

    uint32_t get_iss() const
    { return iss; }

    void set_iss(uint32_t value)
    {
        iss = value;
        iss_set = true;
    }

    bool is_iss_set() const
    { return iss_set; }

    uint32_t get_fin_final_seq() const
    { return fin_final_seq + fin_seq_adjust; }

    uint32_t get_fin_seq_adjust()
    { return fin_seq_adjust; }

    uint32_t get_fin_i_seq() const
    { return fin_i_seq; }

    // set final seq # any packet rx'ed with seq > is bad
    void set_fin_seq_status_seen(const TcpSegmentDescriptor&);

    bool is_fin_seq_set() const
    { return fin_seq_set; }

    uint32_t get_ts_last_packet() const
    { return ts_last_packet; }

    void set_ts_last_packet(uint32_t timestamp)
    { ts_last_packet = timestamp; }

    bool is_ack_valid(uint32_t cur)
    {
        if ( ( snd_una == 0 ) && ( snd_nxt == 0 ) )
            return true;

        bool valid = SEQ_LEQ(cur, snd_nxt);
        if ( !valid )
            tcpStats.invalid_ack++;

        return valid;
    }

    uint32_t get_ts_last() const
    { return ts_last; }

    void set_ts_last(uint32_t timestamp)
    { ts_last = timestamp; }

    uint16_t get_tf_flags() const
    { return tf_flags; }

    void set_tf_flags(uint16_t flags)
    { this->tf_flags |= flags; }

    void clear_tf_flags(uint16_t flags)
    { this->tf_flags &= ~flags; }

    uint16_t get_wscale() const
    { return wscale; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_wscale(uint16_t value)
    { wscale = value; }

    uint16_t get_mss() const
    { return mss; }

    // cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
    void set_mss(uint16_t value)
    { mss = value; }

    uint8_t get_tcp_options_len() const
    { return tcp_options_len; }

    void set_tcp_options_len(uint8_t length)
    { tcp_options_len = length; }

    void cache_mac_address(const TcpSegmentDescriptor&, uint8_t direction);
    bool compare_mac_addresses(const uint8_t eth_addr[]);

    bool is_rst_pkt_sent() const
    { return rst_pkt_sent; }

    void set_flush_policy(FlushPolicy policy);
    FlushPolicy get_flush_policy() const
    { return flush_policy; }

    void set_order(uint8_t packet_order)
    { order = packet_order; }

    void init_tcp_state(TcpSession*);
    void set_splitter(snort::StreamSplitter* ss);
    void set_splitter(const snort::Flow* flow);
    void set_splitter_with_rescan(snort::StreamSplitter* ss, uint32_t seq);
    uint32_t get_paf_position() const;

    snort::StreamSplitter* get_splitter()
    { return splitter; }

    uint32_t get_service_search_byte_limit() const
    { return service_search_byte_limit; }

    void disable_reassembly(snort::Flow* f);

    void init_on_syn_sent(TcpSegmentDescriptor&);
    void init_on_syn_recv(const TcpSegmentDescriptor&);
    void init_on_synack_sent(TcpSegmentDescriptor&);
    void init_on_synack_recv(const TcpSegmentDescriptor&);
    void init_on_data_seg_sent(TcpSegmentDescriptor&);
    void init_on_data_seg_recv(const TcpSegmentDescriptor&);
    void init_on_late_synack(TcpSegmentDescriptor&);
    void finish_server_init(TcpSegmentDescriptor&);
    void finish_client_init(const TcpSegmentDescriptor&);

    bool validate_sent_seq(TcpSegmentDescriptor&);
    void update_tracker_ack_recv(TcpSegmentDescriptor&);
    void update_tracker_ack_sent(TcpSegmentDescriptor&);
    void update_tracker_no_ack_recv(const TcpSegmentDescriptor&);
    void update_tracker_no_ack_sent(const TcpSegmentDescriptor&);
    bool update_on_3whs_ack(TcpSegmentDescriptor&);
    void update_on_bad_rst(TcpSegmentDescriptor&);
    TcpNormalizer::RstStatus is_rst_valid_syn_sent(TcpSegmentDescriptor&);
    TcpNormalizer::RstStatus handle_rst_packet(TcpSegmentDescriptor&, bool flush,
        TcpStreamTracker::TcpState next_state = TcpStreamTracker::TCP_CLOSED);
    void update_on_rst_sent();
    bool update_on_fin_recv(TcpSegmentDescriptor&);
    bool update_on_fin_sent(TcpSegmentDescriptor&);
    ValidSeqStatus is_segment_seq_valid(TcpSegmentDescriptor&);
    bool set_held_packet(snort::Packet*);
    bool is_retransmit_of_held_packet(snort::Packet*);
    void finalize_held_packet(snort::Packet*);
    void finalize_held_packet(snort::Flow*);
    void perform_fin_recv_flush(TcpSegmentDescriptor&);
    void kickstart_asymmetric_flow(
        const TcpSegmentDescriptor& tsd, uint32_t max_queued_bytes);
    uint32_t perform_partial_flush();
    bool is_holding_packet() const;

    // max_remove < 0 means time out all eligible packets.
    // Return whether there are more packets that need to be released.
    static bool release_held_packets(const timeval& cur_time, int max_remove);
    static bool adjust_expiration(uint32_t new_timeout_ms, const timeval& now);

    uint32_t held_pkt_seq = 0;

    bool client_tracker;
    bool midstream_initial_ack_flush = false;
    // sizes of the owned reassemblers, recorded at allocation; these fill padding
    uint8_t reassembler_mem = 0;
    uint8_t oaitw_reassembler_mem = 0;

// FIXIT-L make these non-public
    TcpNormalizerPolicy normalizer;
    TcpReassemblySegments seglist;
    TcpReassembler* reassembler = nullptr;
    TcpReassembler* oaitw_reassembler = nullptr;
    TcpSession* session = nullptr;
    TcpAlerts tcp_alerts;

    uint64_t bytes_skipped = 0;    // number of bytes skipped in the stream
    uint64_t bytes_missing = 0;    // number of bytes missing in the stream
    uint32_t holes_detected = 0;   // number of holes detected in the stream

    uint32_t r_win_base = 0; // remote side window base sequence number (the last ack we got)
    uint32_t small_seg_count = 0;
    FinSeqNumStatus fin_seq_status = FIN_NOT_SEEN;

    // Reassemblers and overlap state are heap objects outside sizeof(TcpSession)
    void sync_helper_mem();
    void release_helper_mem();

private:
    void update_flush_policy(snort::StreamSplitter*);
    void update_midstream_rcv_wnd(const TcpSegmentDescriptor&);

    TcpState tcp_state;
    TcpEvent tcp_event = TCP_MAX_EVENTS;

    snort::StreamSplitter* splitter = nullptr;
    std::list<HeldPacket>::const_iterator held_packet;
    uint32_t ts_last_packet = 0;
    uint32_t ts_last = 0;       // last timestamp (for PAWS)
    uint32_t fin_final_seq = 0;
    uint32_t fin_i_seq = 0;
    uint32_t fin_seq_adjust = 0;
    uint16_t mss = 0;           // max segment size
    uint16_t wscale = 0;        // window scale setting
    uint16_t tf_flags = 0;
    uint8_t mac_addr[6] = { };
    uint8_t tcp_options_len = 0;
    bool iss_set = false;       // ISS 0 is a valid ISN
    uint16_t helper_mem = 0;    // charged to the flow by sync_helper_mem(); fills padding
    FlushPolicy flush_policy = STREAM_FLPOLICY_IGNORE;
    bool mac_addr_valid = false;
    bool fin_seq_set = false;  // FIXIT-M should be obviated by tcp state
    bool rst_pkt_sent = false;

    uint8_t order = IN_SEQUENCE;
    uint32_t hole_left_edge = 0;   // First left hole
    uint32_t hole_right_edge = 0;

    uint32_t rcv_nxt = 0;          // RCV.NXT - receive next
    uint32_t rcv_wnd = 0;          // RCV.WND - receive window
    uint32_t snd_una = 0;          // SND.UNA - send unacknowledged
    uint32_t snd_nxt = 0;          // SND.NXT - send next
    uint32_t snd_wnd = 0;          // SND.WND - send window
    uint32_t snd_wl1 = 0;          // SND.WL1 - segment sequence number used for last window update
    uint32_t snd_wl2 = 0;          // SND.WL2 - segment acknowledgment number used for last window update
    uint32_t iss = 0;              // ISS     - initial send sequence number
    uint32_t irs = 0;              // IRS     - initial receive sequence number
    uint16_t snd_up = 0;           // SND.UP  - send urgent pointer
    uint16_t rcv_up = 0;           // RCV.UP  - receive urgent pointer
    // Cached byte allowance while Wizard's Magic splitter is active.
    uint32_t service_search_byte_limit = 0;

};

// <--- note -- the 'state' parameter must be a reference
inline TcpStreamTracker::TcpState& operator++(TcpStreamTracker::TcpState& state, int)
{
    if ( state < TcpStreamTracker::TCP_MAX_STATES )
        state = static_cast<TcpStreamTracker::TcpState>( static_cast<int>(state) + 1 );
    else
        state = TcpStreamTracker::TCP_MAX_STATES;

    return state;
}

#endif
