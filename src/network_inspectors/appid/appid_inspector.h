//--------------------------------------------------------------------------
// Copyright (C) 2016-2026 Cisco and/or its affiliates. All rights reserved.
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

// appid_inspector.h author davis mcpherson <davmcphe@cisco.com>
// Created on: May 10, 2016

#ifndef APPID_INSPECTOR_H
#define APPID_INSPECTOR_H

#include "appid_config.h"
#include "appid_module.h"
#include "application_ids.h"
#include "flow/flow.h"

namespace snort
{
struct Packet;
struct SnortConfig;
}

class AppIdInspector : public snort::Inspector
{
public:

    AppIdInspector(AppIdModule&);
    ~AppIdInspector() override;

    bool configure(snort::SnortConfig*) override;
    void show(const snort::SnortConfig*) const override;
    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    void tinit() override;
    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    void tterm() override;
    void tear_down(snort::SnortConfig*, bool) override;
    void eval(snort::Packet*) override;
    AppIdContext& get_ctxt()
    { return ctxt; }

    const AppIdConfig& get_config() const
    { return *config; }

    void request_shadow_traffic(bool b)
    { enable_shadow_traffic_requested = b; }

    bool shadow_traffic_was_requested() const
    { return enable_shadow_traffic_requested; }

    static unsigned get_pub_id();
    static unsigned get_shadowtraffic_pub_id();
    static unsigned get_deviceinfo_pub_id();

private:
    AppIdConfig* config = nullptr;
    AppIdContext ctxt;
    bool enable_shadow_traffic_requested = false;
    static unsigned cached_global_pub_id;
    static unsigned cached_shadowtraffic_pub_id;
    static unsigned cached_deviceinfo_pub_id;
    static void third_party_tinit();
    static void third_party_tfini();
};

extern const snort::InspectApi appid_inspector_api;

extern OdpControlContext* odp_control_thread_ctxt;
extern THREAD_LOCAL OdpPacketThreadContext* odp_thread_local_ctxt;
extern THREAD_LOCAL OdpContext* pkt_thread_odp_ctxt;
extern THREAD_LOCAL ThirdPartyAppIdContext* pkt_thread_tp_appid_ctxt;

#endif

