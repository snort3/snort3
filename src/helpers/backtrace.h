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
// backtrace.h author Oleksandr Fatieiev <ofatieie@cisco.com>

#ifndef BACKTRACE_H
#define BACKTRACE_H

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "sigsafe.h"
#include "cpu_registers_platform.h"

#ifdef HAVE_LIBUNWIND
#define CPU_REGISTER_PROBE_LIMIT 32
#define UNW_LOCAL_ONLY
#include <libunwind.h>
#include <dlfcn.h>
#include <cassert>
#include <optional>

class CpuRegisters
{
public:
	static constexpr unsigned probe_limit = CPU_REGISTER_PROBE_LIMIT;
	static constexpr unsigned capacity =
		(cpu_registers_platform::best_effort ? probe_limit : 0) +
		sizeof(cpu_registers_platform::ids) / sizeof(cpu_registers_platform::ids[0]);

	struct Register
	{
		std::optional<uint64_t> value;
		unsigned id = 0;
	};

	bool append(Register reg);
	unsigned size() const { return count; }
	const Register& operator[](unsigned index) const
	{
		assert(index < count);
		return values[index];
	}

private:
	unsigned count = 0;
	Register values[capacity] = {};
};

void print_cpu_registers(SigSafePrinter& ssp, const CpuRegisters& registers);
CpuRegisters collect_cpu_registers(unw_cursor_t& cursor);
#endif

void print_backtrace(SigSafePrinter& ssp, const void* signal_context = nullptr);

#endif
