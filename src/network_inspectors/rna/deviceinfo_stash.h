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

// deviceinfo_stash.h author Umang Sharma <umasharm@cisco.com>

#ifndef DEVICEINFO_STASH_H
#define DEVICEINFO_STASH_H

#include <string>
#include <vector>

#include "flow/flow_stash.h"

#define STASH_DEVICEINFO "deviceinfo"

class DeviceInfoStash : public snort::StashGenericObject
{
public:
    std::vector<std::string> deviceinfo;

    DeviceInfoStash() = default;
    ~DeviceInfoStash() override = default;
};

#endif
