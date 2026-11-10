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
// cpu_registers_platform.h author Mykola Korniichuk <mkorniic@cisco.com>

#ifndef CPU_REGISTERS_PLATFORM_H
#define CPU_REGISTERS_PLATFORM_H

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#if defined(__APPLE__) && defined(__arm64__)
#define CPU_REGISTERS_DARWIN_ARM64
#endif

#if defined(__APPLE__) && defined(__x86_64__)
#define CPU_REGISTERS_DARWIN_X86_64
#endif

#ifdef HAVE_LIBUNWIND
#ifndef UNW_LOCAL_ONLY
#define UNW_LOCAL_ONLY
#endif
#include <libunwind.h>
#ifdef CPU_REGISTERS_DARWIN_X86_64
#include <sys/ucontext.h>
#endif
#endif

namespace cpu_registers_platform
{

#if defined(__x86_64__)
inline constexpr const char* architecture = "x86_64";
#elif defined(__aarch64__) or defined(CPU_REGISTERS_DARWIN_ARM64)
inline constexpr const char* architecture = "aarch64";
#else
inline constexpr const char* architecture = "unknown";
#endif

#if defined(__linux__) && defined(__aarch64__)
inline constexpr bool skip_signal_trampoline = true;
#else
inline constexpr bool skip_signal_trampoline = false;
#endif

#if defined(HAVE_LIBUNWIND) && !defined(__x86_64__) && \
    !defined(__aarch64__) && !defined(CPU_REGISTERS_DARWIN_ARM64)
inline constexpr bool best_effort = true;
#else
inline constexpr bool best_effort = false;
#endif

#ifdef HAVE_LIBUNWIND
#if defined(__x86_64__)
inline constexpr unw_regnum_t stack_pointer = UNW_X86_64_RSP;
inline constexpr unw_regnum_t instruction_pointer = UNW_X86_64_RIP;
inline constexpr unw_regnum_t ids[] =
{
    UNW_X86_64_RAX, UNW_X86_64_RBX, UNW_X86_64_RCX, UNW_X86_64_RDX,
    UNW_X86_64_RSI, UNW_X86_64_RDI, UNW_X86_64_RBP, UNW_X86_64_RSP,
    UNW_X86_64_R8, UNW_X86_64_R9, UNW_X86_64_R10, UNW_X86_64_R11,
    UNW_X86_64_R12, UNW_X86_64_R13, UNW_X86_64_R14, UNW_X86_64_R15,
    UNW_X86_64_RIP
};
#ifdef CPU_REGISTERS_DARWIN_X86_64
using DarwinThreadState = decltype(ucontext_t{}.uc_mcontext->__ss);
struct SignalRegister
{
    unw_regnum_t id;
    decltype(DarwinThreadState::__rax) DarwinThreadState::*member;
};

inline constexpr SignalRegister signal_registers[] =
{
    { UNW_X86_64_RAX, &DarwinThreadState::__rax },
    { UNW_X86_64_RBX, &DarwinThreadState::__rbx },
    { UNW_X86_64_RCX, &DarwinThreadState::__rcx },
    { UNW_X86_64_RDX, &DarwinThreadState::__rdx },
    { UNW_X86_64_RSI, &DarwinThreadState::__rsi },
    { UNW_X86_64_RDI, &DarwinThreadState::__rdi },
    { UNW_X86_64_RBP, &DarwinThreadState::__rbp },
    { UNW_X86_64_RSP, &DarwinThreadState::__rsp },
    { UNW_X86_64_R8, &DarwinThreadState::__r8 },
    { UNW_X86_64_R9, &DarwinThreadState::__r9 },
    { UNW_X86_64_R10, &DarwinThreadState::__r10 },
    { UNW_X86_64_R11, &DarwinThreadState::__r11 },
    { UNW_X86_64_R12, &DarwinThreadState::__r12 },
    { UNW_X86_64_R13, &DarwinThreadState::__r13 },
    { UNW_X86_64_R14, &DarwinThreadState::__r14 },
    { UNW_X86_64_R15, &DarwinThreadState::__r15 },
    { UNW_X86_64_RIP, &DarwinThreadState::__rip }
};
static_assert(sizeof(signal_registers) / sizeof(signal_registers[0]) ==
    sizeof(ids) / sizeof(ids[0]));
#endif
#elif defined(__aarch64__) or defined(CPU_REGISTERS_DARWIN_ARM64)
inline constexpr unw_regnum_t stack_pointer = UNW_AARCH64_SP;
inline constexpr unw_regnum_t instruction_pointer = UNW_AARCH64_PC;
inline constexpr unw_regnum_t ids[] =
{
    UNW_AARCH64_X0, UNW_AARCH64_X1, UNW_AARCH64_X2, UNW_AARCH64_X3,
    UNW_AARCH64_X4, UNW_AARCH64_X5, UNW_AARCH64_X6, UNW_AARCH64_X7,
    UNW_AARCH64_X8, UNW_AARCH64_X9, UNW_AARCH64_X10, UNW_AARCH64_X11,
    UNW_AARCH64_X12, UNW_AARCH64_X13, UNW_AARCH64_X14, UNW_AARCH64_X15,
    UNW_AARCH64_X16, UNW_AARCH64_X17, UNW_AARCH64_X18, UNW_AARCH64_X19,
    UNW_AARCH64_X20, UNW_AARCH64_X21, UNW_AARCH64_X22, UNW_AARCH64_X23,
    UNW_AARCH64_X24, UNW_AARCH64_X25, UNW_AARCH64_X26, UNW_AARCH64_X27,
    UNW_AARCH64_X28, UNW_AARCH64_X29, UNW_AARCH64_X30,
    UNW_AARCH64_SP, UNW_AARCH64_PC
};
#else
inline constexpr unw_regnum_t stack_pointer = UNW_REG_SP;
inline constexpr unw_regnum_t instruction_pointer = UNW_REG_IP;
inline constexpr unw_regnum_t ids[] =
{
    UNW_REG_IP, UNW_REG_SP
};
#endif

#endif

}

#endif
