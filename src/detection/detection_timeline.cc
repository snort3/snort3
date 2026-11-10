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

// detection_timeline.cc author Steve Chew <stechew@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "detection_timeline.h"

#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "flow/flow.h"
#include "framework/inspector.h"
#include "main/analyzer.h"
#include "main/policy.h"
#include "main/snort_module.h"
#include "main/thread.h"
#include "protocols/packet.h"
#include "trace/trace_api.h"

#include "context_switcher.h"
#include "fp_detect.h"
#include "ips_context.h"

#ifdef UNIT_TEST
#include "catch/snort_catch.h"
#endif

using namespace snort;

// the number of the wire packet between its arm and finish with the
// timeline enabled, or 0.  an offloaded packet returns before its finish, and
// the next wire packet's context is used before it is decoded, so policy
// changes are logged only for the contexts of the armed packet
static THREAD_LOCAL uint64_t timeline_packet = 0;
static THREAD_LOCAL bool policy_quiet = false;
static THREAD_LOCAL const char* detect_via = nullptr;
static THREAD_LOCAL const char* detect_by = nullptr;
static THREAD_LOCAL const Packet* kind_packet = nullptr;
static THREAD_LOCAL const char* kind_name = nullptr;
static THREAD_LOCAL const char* kind_source = nullptr;

// dce and smb build these from a PDU and keep its flags, including rebuilt stream
static bool is_service_pseudo(const Packet* p)
{
    return ( p->packet_flags & PKT_PSEUDO ) and
        p->pseudo_type >= PSEUDO_PKT_DCE_SEG and p->pseudo_type <= PSEUDO_PKT_SMB_TRANS;
}

static const char* packet_kind(const Packet* p)
{
    if ( const char* kind = TimelinePacketKind::get(p) )
        return kind;

    if ( is_service_pseudo(p) )
        return "pseudo";

    if ( p->packet_flags & PKT_REBUILT_STREAM )
        return "pdu";

    if ( p->packet_flags & PKT_REBUILT_FRAG )
        return "frag";

    if ( p->is_cooked() )
        return "pseudo";

    if ( p->context and p == p->context->wire_packet )
        return "wire";

    // built by an inspector or at flow teardown without a flag for its kind
    return "other";
}

// the source of a packet of the given kind, if known
static const char* packet_source(const Packet* p, const char* kind)
{
    if ( const char* source = TimelinePacketKind::get_source(p) )
        return source;

    if ( strcmp(kind, "pseudo") )
        return nullptr;

    // get_pseudo_type() has no name for this type
    if ( p->pseudo_type == PSEUDO_PKT_UDP_QUIC )
        return "udp_quic";

    return p->get_pseudo_type();
}

// a policy change is logged on the current context's packet, which must be
// from the armed wire packet and decoded
static bool logs_policy_change(const IpsContext* c)
{
    return timeline_packet and c and c->packet_number == timeline_packet and
        c->packet and c->packet->pkth;
}

static void timeline_vlogf(const Packet* p, const char* fmt, va_list ap)
{
    char msg[512];
    vsnprintf(msg, sizeof(msg), fmt, ap);

    const IpsContext* c = p->context;
    const ContextSwitcher* sw = Analyzer::get_switcher();
    const IpsContext* current = sw ? sw->get_context() : nullptr;
    const IpsPolicy* ips = get_ips_policy();

    char nested[40] = "";

    if ( c and current and current != c )
        snprintf(nested, sizeof(nested), " (in ctx %" PRIu64 ")", current->context_num);

    trace_ulogf(snort_trace, TRACE_TIMELINE, p,
        "pkt %" PRIu64 " ctx %" PRIu64 " ips %" PRIu64 " %-6s: %s%s\n",
        c ? c->packet_number : 0, c ? c->context_num : 0,
        ips ? ips->user_policy_id : 0, packet_kind(p), msg, nested);
}

namespace snort
{
bool timeline_enabled(const Packet* p)
{ return trace_enabled(snort_trace, TRACE_TIMELINE, DEFAULT_TRACE_LOG_LEVEL, p); }

void timeline_logf(const Packet* p, const char* fmt, ...)
{
    if ( !timeline_enabled(p) )
        return;

    va_list ap;
    va_start(ap, fmt);
    timeline_vlogf(p, fmt, ap);
    va_end(ap);
}

TimelineDetectVia::TimelineDetectVia(const char* via, const char* by) :
    prev(detect_via), prev_by(detect_by)
{
    detect_via = via;
    detect_by = by;
}

TimelineDetectVia::~TimelineDetectVia()
{
    detect_via = prev;
    detect_by = prev_by;
}

const char* TimelineDetectVia::get()
{ return detect_via; }
}

TimelinePacketKind::TimelinePacketKind(const Packet* p, const char* kind, const char* source) :
    prev_packet(kind_packet), prev_kind(kind_name), prev_source(kind_source)
{
    kind_packet = p;
    kind_name = kind;
    kind_source = source;
}

TimelinePacketKind::~TimelinePacketKind()
{
    kind_packet = prev_packet;
    kind_name = prev_kind;
    kind_source = prev_source;
}

const char* TimelinePacketKind::get(const Packet* p)
{ return ( p and p == kind_packet ) ? kind_name : nullptr; }

const char* TimelinePacketKind::get_source(const Packet* p)
{ return ( p and p == kind_packet ) ? kind_source : nullptr; }

void timeline_arm(const Packet* p)
{
    // the packet is not filtered here: it has no flow yet, and filtering it
    // would save the packet's match rather than the flow's.  each line is
    // filtered when it is logged
    if ( trace_enabled(snort_trace, TRACE_TIMELINE) )
        timeline_packet = p->context->packet_number;
}

void timeline_start(const Packet* p)
{
    if ( !timeline_enabled(p) )
        return;

    timeline_logf(p, "start %s %uB retry=%s",
        p->is_from_client() ? "c2s" : (p->is_from_server() ? "s2c" : "-"),
        p->dsize, p->is_retry() ? "yes" : "no");
}

void timeline_finish(const Packet* p)
{
    if ( p->context and p == p->context->wire_packet and
        p->context->packet_number == timeline_packet )
        timeline_packet = 0;
}

TimelinePolicyQuiet::TimelinePolicyQuiet() : prev(policy_quiet)
{ policy_quiet = true; }

TimelinePolicyQuiet::~TimelinePolicyQuiet()
{ policy_quiet = prev; }

void timeline_ips_policy_changed(const IpsPolicy* from, const IpsPolicy* to)
{
    if ( !timeline_packet or policy_quiet )
        return;

    const ContextSwitcher* sw = Analyzer::get_switcher();
    const IpsContext* c = sw ? sw->get_context() : nullptr;

    if ( !logs_policy_change(c) )
        return;

    // the user policy id is ips.id, and is not unique.  when ips.id is not
    // set, it is 0 for a policy without rules, and the parser sets it to 1
    // for a policy with rules, even if another policy already uses 1.  so
    // two policies without ips.id that both have rules show as 1 -> 1.  the
    // index is the policy's position in the policy map, which is unique, so
    // log it too to show which policy was selected.  index 0 is the main
    // config's policy, 1 is the built-in empty policy, and the policies the
    // binder loads follow
    timeline_logf(c->packet, "ips_policy changed from %" PRIu64 " -> %" PRIu64
        " (index %u -> %u)",
        from ? from->user_policy_id : 0, to ? to->user_policy_id : 0,
        from ? from->policy_id : 0, to ? to->policy_id : 0);
}

void timeline_detect(const Packet* p)
{
    if ( !timeline_enabled(p) )
        return;

    const char* gadget = detect_by ? detect_by :
        (( p->flow and p->flow->gadget ) ? p->flow->gadget->get_alias_name() : "none");
    const char* raw_skipped = ( !p->is_rebuilt() and fp_skips_raw_tcp(p) ) ? " raw_skipped" : "";

    const char* kind = packet_kind(p);
    char source[40] = "";

    if ( const char* name = packet_source(p, kind) )
        snprintf(source, sizeof(source), " %s=%s", kind, name);

    if ( !detect_via )
        timeline_logf(p, "detect via direct(%s)%s%s", gadget, source, raw_skipped);

    else if ( !strcmp(detect_via, "framework") )
        timeline_logf(p, "detect via framework%s%s", source, raw_skipped);

    else
        timeline_logf(p, "detect via %s(%s)%s%s", detect_via, gadget, source, raw_skipped);
}


//--------------------------------------------------------------------------
// unit tests
//--------------------------------------------------------------------------

#ifdef UNIT_TEST
TEST_CASE("timeline packet kind", "[timeline]")
{
    IpsContext c;
    c.wire_packet = c.packet;
    Packet* p = c.wire_packet;

    SECTION("wire")
    {
        CHECK(!strcmp(packet_kind(p), "wire"));
    }
    SECTION("not the wire packet is other")
    {
        Packet q(false);
        CHECK(!strcmp(packet_kind(&q), "other"));
    }
    SECTION("pdu")
    {
        p->packet_flags = PKT_PSEUDO | PKT_REBUILT_STREAM;
        CHECK(!strcmp(packet_kind(p), "pdu"));
    }
    SECTION("frag")
    {
        p->packet_flags = PKT_PSEUDO | PKT_REBUILT_FRAG;
        CHECK(!strcmp(packet_kind(p), "frag"));
    }
    SECTION("other cooked packets are pseudo")
    {
        p->packet_flags = PKT_PSEUDO;
        p->pseudo_type = PSEUDO_PKT_TCP;
        CHECK(!strcmp(packet_kind(p), "pseudo"));
        CHECK(!strcmp(packet_source(p, "pseudo"), "stream_tcp"));

        p->pseudo_type = PSEUDO_PKT_UDP_QUIC;
        CHECK(!strcmp(packet_kind(p), "pseudo"));
        CHECK(!strcmp(packet_source(p, "pseudo"), "udp_quic"));
    }
    SECTION("other packets have no source unless named")
    {
        Packet q(false);
        CHECK(packet_source(&q, packet_kind(&q)) == nullptr);
        CHECK(packet_source(p, packet_kind(p)) == nullptr);
    }
    SECTION("a packet named while in scope")
    {
        Packet q(false);
        {
            TimelinePacketKind file(&q, "file");
            CHECK(!strcmp(packet_kind(&q), "file"));
            CHECK(!strcmp(packet_kind(p), "wire"));
            {
                TimelinePacketKind inner(p, "file");
                CHECK(!strcmp(packet_kind(p), "file"));
                CHECK(!strcmp(packet_kind(&q), "other"));
            }
            CHECK(!strcmp(packet_kind(&q), "file"));
        }
        CHECK(!strcmp(packet_kind(&q), "other"));
        CHECK(TimelinePacketKind::get(nullptr) == nullptr);
        CHECK(TimelinePacketKind::get_source(nullptr) == nullptr);
    }
    SECTION("a packet named with its source while in scope")
    {
        Packet q(false);
        p->packet_flags = PKT_PSEUDO | PKT_REBUILT_FRAG;
        {
            TimelinePacketKind other(&q, "other", "http_scan");
            CHECK(!strcmp(packet_kind(&q), "other"));
            CHECK(!strcmp(packet_source(&q, "other"), "http_scan"));
            {
                TimelinePacketKind socks(p, "pseudo", "socks_udp");
                CHECK(!strcmp(packet_kind(p), "pseudo"));
                CHECK(!strcmp(packet_source(p, "pseudo"), "socks_udp"));
                CHECK(packet_source(&q, "other") == nullptr);
            }
            CHECK(!strcmp(packet_kind(p), "frag"));
            CHECK(!strcmp(packet_source(&q, "other"), "http_scan"));
            {
                TimelinePacketKind file(&q, "file");
                CHECK(packet_source(&q, "file") == nullptr);
            }
            CHECK(!strcmp(packet_source(&q, "other"), "http_scan"));
        }
        CHECK(packet_source(&q, "other") == nullptr);
    }
    SECTION("dce and smb pseudo packets keep the rebuilt stream flag")
    {
        p->packet_flags = PKT_PSEUDO | PKT_REBUILT_STREAM;

        for ( auto t : { PSEUDO_PKT_DCE_SEG, PSEUDO_PKT_DCE_FRAG, PSEUDO_PKT_SMB_SEG,
            PSEUDO_PKT_SMB_TRANS } )
        {
            p->pseudo_type = t;
            const bool service = is_service_pseudo(p);
            CHECK(service);
            CHECK(!strcmp(packet_kind(p), "pseudo"));
        }
        p->pseudo_type = PSEUDO_PKT_USER;
        const bool service = is_service_pseudo(p);
        CHECK(!service);
        CHECK(!strcmp(packet_kind(p), "pdu"));
    }
    SECTION("pseudo type is ignored without the pseudo flag")
    {
        p->packet_flags = 0;
        p->pseudo_type = PSEUDO_PKT_DCE_FRAG;
        const bool service = is_service_pseudo(p);
        CHECK(!service);
        CHECK(!strcmp(packet_kind(p), "wire"));
    }
    p->packet_flags = 0;
}

TEST_CASE("timeline policy changes of the armed packet", "[timeline]")
{
    IpsContext c;
    DAQ_PktHdr_t pkth = { };
    c.wire_packet = c.packet;
    c.packet_number = 7;
    bool logged;

    timeline_packet = 0;
    logged = logs_policy_change(&c);
    CHECK(!logged);

    timeline_packet = 7;

    SECTION("not decoded")
    {
        logged = logs_policy_change(&c);
        CHECK(!logged);
    }
    SECTION("decoded")
    {
        c.packet->pkth = &pkth;
        logged = logs_policy_change(&c);
        CHECK(logged);
    }
    SECTION("another wire packet, as after an offload")
    {
        c.packet->pkth = &pkth;
        c.packet_number = 8;
        logged = logs_policy_change(&c);
        CHECK(!logged);

        timeline_finish(c.packet);
        CHECK(timeline_packet == 7);
    }
    SECTION("finished")
    {
        timeline_finish(c.packet);
        CHECK(timeline_packet == 0);
    }
    c.packet->pkth = nullptr;
    timeline_packet = 0;
}

TEST_CASE("timeline detect via nesting", "[timeline]")
{
    const char* outer = TimelineDetectVia::get();
    {
        TimelineDetectVia a("framework");
        CHECK(!strcmp(TimelineDetectVia::get(), "framework"));
        {
            TimelineDetectVia b("alt_packet");
            CHECK(!strcmp(TimelineDetectVia::get(), "alt_packet"));
        }
        CHECK(!strcmp(TimelineDetectVia::get(), "framework"));
    }
    CHECK(TimelineDetectVia::get() == outer);
}

TEST_CASE("timeline detect by nesting", "[timeline]")
{
    const char* outer = detect_by;
    {
        TimelineDetectVia a("direct", "dns");
        CHECK(!strcmp(detect_by, "dns"));
        {
            // a nested caller without a name falls back to the flow's gadget
            TimelineDetectVia b("alt_packet");
            CHECK(detect_by == nullptr);
        }
        CHECK(!strcmp(detect_by, "dns"));
    }
    CHECK(detect_by == outer);
}

TEST_CASE("timeline policy quiet nesting", "[timeline]")
{
    CHECK(!policy_quiet);
    {
        TimelinePolicyQuiet a;
        CHECK(policy_quiet);
        {
            TimelinePolicyQuiet b;
            CHECK(policy_quiet);
        }
        CHECK(policy_quiet);
    }
    CHECK(!policy_quiet);
}
#endif
