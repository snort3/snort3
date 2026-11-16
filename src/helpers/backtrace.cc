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
// backtrace.cc author Oleksandr Fatieiev <ofatieie@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "backtrace.h"

#ifdef HAVE_LIBUNWIND
#ifdef __APPLE__
#include <sys/ucontext.h>

static CpuRegisters collect_signal_registers(const void* raw_context)
{
    CpuRegisters registers;
    const auto& context = *static_cast<const ucontext_t*>(raw_context);
    if (!context.uc_mcontext)
        return registers;
    [[maybe_unused]] const auto& state = context.uc_mcontext->__ss;
#if defined(CPU_REGISTERS_DARWIN_X86_64)
    for (const auto& reg : cpu_registers_platform::signal_registers)
        registers.append({ state.*reg.member, static_cast<unsigned>(reg.id) });
#elif defined(CPU_REGISTERS_DARWIN_ARM64)
    for (unsigned index = 0; index < 29; ++index)
        registers.append({ state.__x[index], UNW_AARCH64_X0 + index });
    registers.append({ __darwin_arm_thread_state64_get_fp(state), UNW_AARCH64_X29 });
    registers.append({ __darwin_arm_thread_state64_get_lr(state), UNW_AARCH64_X30 });
    registers.append({ __darwin_arm_thread_state64_get_sp(state), UNW_AARCH64_SP });
    registers.append({ __darwin_arm_thread_state64_get_pc(state), UNW_AARCH64_PC });
#endif
    return registers;
}
#endif

static constexpr unsigned hex_width = sizeof(unw_word_t) * 2;

bool CpuRegisters::append(Register reg)
{
    if (count >= capacity)
        return false;

    values[count++] = reg;
    return true;
}

void print_cpu_registers(SigSafePrinter& ssp, const CpuRegisters& registers)
{
    ssp.printf("== CPU Registers (arch=%s) ==\n", cpu_registers_platform::architecture);
    if constexpr (cpu_registers_platform::best_effort)
        ssp.printf("best-effort: probing register IDs below %u\n",
            static_cast<uint64_t>(CpuRegisters::probe_limit));

    uint64_t register_number = 0;
    for (unsigned index = 0; index < registers.size(); ++index)
    {
        const auto& reg = registers[index];
        const char* name = nullptr;
        if (reg.id == static_cast<unsigned>(cpu_registers_platform::stack_pointer))
            name = "sp";
        else if (reg.id == static_cast<unsigned>(cpu_registers_platform::instruction_pointer))
            name = "pc";
        else
            ++register_number;

        if (name)
        {
            if (reg.value)
                ssp.printf(hex_width == 8 ? "%s=0x%08x\n" : "%s=0x%016x\n",
                    name, *reg.value);
            else
                ssp.printf("%s=unavailable\n", name);
        }
        else if (reg.value)
            ssp.printf(hex_width == 8 ? "r%u=0x%08x\n" : "r%u=0x%016x\n",
                register_number, *reg.value);
        else
            ssp.printf("r%u=unavailable\n", register_number);
    }

    ssp.printf("== End CPU Registers ==\n\n");
}

static_assert(sizeof(cpu_registers_platform::ids) / sizeof(cpu_registers_platform::ids[0])
    <= CpuRegisters::capacity);

CpuRegisters collect_cpu_registers(unw_cursor_t& cursor)
{
    CpuRegisters registers;
    for (const auto& id : cpu_registers_platform::ids)
    {
        unw_word_t value = 0;
        std::optional<uint64_t> register_value;
        if (unw_get_reg(&cursor, id, &value) >= 0)
            register_value = static_cast<uint64_t>(value);
        if (!registers.append({ register_value, static_cast<unsigned>(id) }))
            break;
    }

    if constexpr (cpu_registers_platform::best_effort)
    {
        for (unsigned id = 0; id < CpuRegisters::probe_limit; ++id)
        {
            if (id == static_cast<unsigned>(cpu_registers_platform::stack_pointer) ||
                id == static_cast<unsigned>(cpu_registers_platform::instruction_pointer))
                continue;
            unw_word_t value = 0;
            if (unw_get_reg(&cursor, static_cast<unw_regnum_t>(id), &value) < 0)
                continue;
            if (!registers.append({ static_cast<uint64_t>(value), id }))
                break;
        }
    }

    return registers;
}
#endif

void print_backtrace([[maybe_unused]] SigSafePrinter& ssp,
    [[maybe_unused]] const void* signal_context)
{
#ifdef HAVE_LIBUNWIND
    int ret;

    // grab the machine context and initialize the cursor
    unw_context_t context;
    if ((ret = unw_getcontext(&context)) < 0)
    {
        ssp.printf("unw_getcontext failed: %s (%d)\n", unw_strerror(ret), static_cast<int64_t>(ret));
        return;
    }

    unw_cursor_t cursor;
    if ((ret = unw_init_local(&cursor, &context)) < 0)
    {
        ssp.printf("unw_init_local failed: %s (%d)\n", unw_strerror(ret), static_cast<int64_t>(ret));
        return;
    }

    ssp.printf("Backtrace:\n");

    // walk the stack frames
    unsigned frame_num = 0;
    bool signal_frame_found = false;

    CpuRegisters registers;
    bool registers_collected = false;
#ifdef __APPLE__
    if (signal_context)
    {
        registers = collect_signal_registers(signal_context);
        registers_collected = registers.size() > 0;
        if (registers_collected)
        {
            for (unsigned index = 0; index < registers.size(); ++index)
            {
                const auto& reg = registers[index];
                if (!reg.value)
                    continue;
                const unw_regnum_t id = reg.id ==
                    static_cast<unsigned>(cpu_registers_platform::instruction_pointer) ? UNW_REG_IP
                    : reg.id == static_cast<unsigned>(cpu_registers_platform::stack_pointer) ? UNW_REG_SP
                    : static_cast<unw_regnum_t>(reg.id);
                ret = unw_set_reg(&cursor, id, *reg.value);
                if (ret < 0)
                {
                    ssp.printf("unw_set_reg failed: %s (%d)\n",
                        unw_strerror(ret), static_cast<int64_t>(ret));
                    return;
                }
            }
            signal_frame_found = true;
        }
    }

    int step_result = signal_frame_found ? 1 : unw_step(&cursor);
#else
    int step_result = unw_step(&cursor);
#endif

    for (; step_result > 0; step_result = unw_step(&cursor))
    {
#ifndef __APPLE__
        if (!signal_frame_found)
        {
            if (unw_is_signal_frame(&cursor))
            {
                signal_frame_found = true;
                // skip __kernel_rt_sigreturn in vDSO for arm
                if constexpr (cpu_registers_platform::skip_signal_trampoline)
                    continue;
            }
            else
                continue;
        }
#endif

        if (!registers_collected)
        {
            registers = collect_cpu_registers(cursor);
            registers_collected = true;
        }

        unw_word_t pc;
        if ((ret = unw_get_reg(&cursor, UNW_REG_IP, &pc)) < 0)
        {
            ssp.printf("unw_get_reg failed for instruction pointer: %s (%d)\n",
                unw_strerror(ret), static_cast<int64_t>(ret));
            break;
        }

        ssp.printf("  #%u 0x%x", static_cast<uint64_t>(frame_num), static_cast<uint64_t>(pc));

        char sym[1024];
        unw_word_t offset;
        ret = unw_get_proc_name(&cursor, sym, sizeof(sym), &offset);
        switch (-ret)
        {
            case 0:
                // fallthrough
            case UNW_ENOMEM:
                ssp.printf(" in %s+0x%x", sym, static_cast<uint64_t>(offset));
                break;
            case UNW_ENOINFO:
                // fallthrough
            case UNW_EUNSPEC:
                // fallthrough
            default:
                ssp.printf(" unw_get_proc_name failed: %s (%d)", unw_strerror(ret), static_cast<int64_t>(ret));
                break;
        }

        unw_proc_info_t pip;
        if ((ret = unw_get_proc_info(&cursor, &pip)) < 0)
        {
            ssp.printf(" unw_get_proc_info failed: %s (%d)", unw_strerror(ret), static_cast<int64_t>(ret));
        }
        else
        {
            Dl_info dlinfo;
            if (dladdr((void*) (uintptr_t) (pip.start_ip + offset), &dlinfo)
                && dlinfo.dli_fname && *dlinfo.dli_fname)
            {
                ssp.printf(" (%s @0x%x)", dlinfo.dli_fname, static_cast<uint64_t>((uintptr_t)dlinfo.dli_fbase));
            }
        }

        ssp.printf("\n");

        frame_num++;
    }
    if (step_result < 0)
        ssp.printf("unw_step failed: %s (%d)\n", unw_strerror(step_result), static_cast<int64_t>(step_result));

    ssp.printf("\n");
    if (registers_collected)
        print_cpu_registers(ssp, registers);
#else
    return;
#endif
}

