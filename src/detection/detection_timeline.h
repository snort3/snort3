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

// detection_timeline.h author Steve Chew <stechew@cisco.com>

#ifndef DETECTION_TIMELINE_H
#define DETECTION_TIMELINE_H

// The snort.timeline trace logs one line for each step a packet takes
// through stream flushing, inspection, control, IPS policy selection,
// detection, and verdicts, so the order of those steps can be compared:
//
//     pkt 4 ctx 11 ips 1 pdu   : detect via direct(http_inspect)
//     pkt 4 ctx 10 ips 2 wire  : ips_policy changed from 1 -> 2 (index 0 -> 2)
//
// pkt is the wire packet number, shared by the PDUs rebuilt while processing
// it.  ctx is the context number of the logged packet's IpsContext, which
// names one use of a context.  ips is the user policy id (ips.id) of the IPS
// policy in effect when the line is written.  The packet kind is wire, pdu
// (stream rebuilt), frag (defrag rebuilt), pseudo (any other cooked packet,
// such as dce and smb reassembly or socks udp), file (file type detection)
// or other (any other packet built without a flag for its kind).  The detect
// line of a pseudo packet names its source, e.g. pseudo=dce2_rpc_defrag, and
// so does that of an other packet when its source is known, e.g.
// other=http_scan.

#include "main/snort_types.h"

struct IpsPolicy;

namespace snort
{
struct Packet;

SO_PUBLIC bool timeline_enabled(const Packet*);

// logs the line only if the timeline is enabled for the packet;
// check timeline_enabled() first when the arguments are costly to build
SO_PUBLIC void timeline_logf(const Packet*, const char* fmt, ...)
    __attribute__((format (printf, 2, 3)));

// names the caller of DetectionEngine::detect() while in scope.  by names
// the inspector that asked for detection, when it is not the flow's gadget
class SO_PUBLIC TimelineDetectVia
{
public:
    TimelineDetectVia(const char* via, const char* by = nullptr);
    ~TimelineDetectVia();

    static const char* get();

private:
    const char* prev;
    const char* prev_by;
};
}

// a wire packet is armed before flow tracking, so the IPS policy changes
// made for a new flow are logged, and starts after flow tracking, when its
// direction is known.  IPS policy changes are logged only between its arm
// and its finish
void timeline_arm(const snort::Packet*);
void timeline_start(const snort::Packet*);
void timeline_finish(const snort::Packet*);

// IPS policy changes are not logged while in scope, for switches that are
// not a policy decision for the packet, such as restoring the flow's policy
// or switching to another flow's policy to release it
class TimelinePolicyQuiet
{
public:
    TimelinePolicyQuiet();
    ~TimelinePolicyQuiet();

private:
    bool prev;
};

// names the kind of a packet while in scope, for packets built without a
// flag for their kind, and optionally the source that built it
class TimelinePacketKind
{
public:
    TimelinePacketKind(const snort::Packet*, const char* kind, const char* source = nullptr);
    ~TimelinePacketKind();

    static const char* get(const snort::Packet*);
    static const char* get_source(const snort::Packet*);

private:
    const snort::Packet* prev_packet;
    const char* prev_kind;
    const char* prev_source;
};

void timeline_ips_policy_changed(const IpsPolicy* from, const IpsPolicy* to);
void timeline_detect(const snort::Packet*);

#endif

