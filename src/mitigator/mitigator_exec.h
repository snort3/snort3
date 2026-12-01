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
// mitigator_exec.h author Cisco

#ifndef MITIGATOR_EXEC_H
#define MITIGATOR_EXEC_H

#include <cstdint>
#include <string>

#include "main/snort_types.h"

enum class MitigatorExecMode
{
    PROCESS,
    THREAD
};

void mitigator_exec_set_script(const std::string& value);
void mitigator_exec_set_mode(MitigatorExecMode mode);
bool mitigator_exec_configured();
bool mitigator_exec_start();
void mitigator_exec_notify(uint32_t pid);
void mitigator_exec_shutdown();

namespace snort
{
void mitigator_exec_post_daemonize();
}

#endif
