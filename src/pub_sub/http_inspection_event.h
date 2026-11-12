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
// http_inspection_event.h author Volodymyr Bilinskyi <vbilinsk@cisco.com>

#ifndef HTTP_INSPECTION_EVENT_H
#define HTTP_INSPECTION_EVENT_H

#include <cstdint>

#include "framework/data_bus.h"

namespace snort
{

// Published synchronously with a borrowed event and callback Flow; no Packet payload.
// A Flow can receive multiple diagnostics before or after REQUEST_HEADER.
// Consumers decide how each diagnostic affects authorization or enforcement.
class SO_PUBLIC HttpInspectionEvent final : public DataEvent
{
public:
    HttpInspectionEvent(uint32_t gid, uint32_t sid) :
        code((uint64_t{gid} << 32) | uint64_t{sid})
    { }

    // Consumers should treat this as an opaque diagnostic identifier.
    uint64_t get_code() const
    { return code; }

    // Returns the existing built-in message, or an empty string for an unknown code.
    // The returned string is valid for the event lifetime and must not be freed.
    // Copy it if needed after the event is destroyed.
    const char* get_message() const;

private:
    const uint64_t code;
};

}

#endif
