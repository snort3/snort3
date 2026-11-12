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
// http_inspection_event.cc author Volodymyr Bilinskyi <vbilinsk@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "http_inspection_event.h"

#include "service_inspectors/http_inspect/http_module.h"
#include "service_inspectors/http2_inspect/http2_module.h"

using namespace snort;

const char* HttpInspectionEvent::get_message() const
{
    const uint32_t gid = static_cast<uint32_t>(code >> 32);
    const uint32_t sid = static_cast<uint32_t>(code);

    const char* message = nullptr;

    switch (gid)
    {
    case HttpEnums::HTTP_GID:
        message = HttpModule::get_event_message(sid);
        break;

    case Http2Enums::HTTP2_GID:
        message = Http2Module::get_event_message(sid);
        break;

    default:
        break;
    }

    return message ? message : "";
}
