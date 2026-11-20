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
// alt_signal_stack.h author Cisco

#ifndef ALT_SIGNAL_STACK_H
#define ALT_SIGNAL_STACK_H

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

#include "log/messages.h"

#if defined(__SANITIZE_ADDRESS__)
#define ALT_SIGNAL_STACK_ASAN 1
#elif defined(__has_feature)
// cppcheck-suppress syntaxError ; cppcheck models defined(__has_feature) as an object-like macro
#if __has_feature(address_sanitizer)
#define ALT_SIGNAL_STACK_ASAN 1
#endif
#endif

// The signal handlers (crash reporting and mitigation) unwind and symbolize the stack,
// which needs much more than the default SIGSTKSZ (8Kb on most glibc systems).
// AddressSanitizer adds redzones to every instrumented frame, so it needs extra headroom.
#ifdef ALT_SIGNAL_STACK_ASAN
static constexpr size_t MIN_ALT_SIGNAL_STACK_SIZE = 256 * 1024;
#else
static constexpr size_t MIN_ALT_SIGNAL_STACK_SIZE = 64 * 1024;
#endif
#undef ALT_SIGNAL_STACK_ASAN

static size_t get_page_size()
{
    static const size_t size = [] {
        const long page = sysconf(_SC_PAGESIZE);
        return (page > 0) ? static_cast<size_t>(page) : 4096;
    }();
    return size;
}

// 8192 -> 8Kb hardcoded size if SIGSTKSZ is not available (or not defined)
static __attribute__((constructor)) size_t get_stack_size()
{
    static const size_t size = [] {
        const long sigstk = SIGSTKSZ;
        size_t sz = (sigstk > 0) ? static_cast<size_t>(sigstk) : 8192;
        sz = std::max(sz, MIN_ALT_SIGNAL_STACK_SIZE);
        const size_t page = get_page_size();
        return (sz + page - 1) / page * page;
    }();
    return size;
}

// Each thread requires its own alternate signal stack.
// To avoid rewriting the stack with other threads' data, the alt stack pointer buffer should be THREAD_LOCAL.
// The returned pointer is the base of the mapping, which starts with an inaccessible guard page,
// so a stack overflow faults immediately instead of silently corrupting adjacent memory.
static uint8_t* create_alt_signal_stack()
{
#ifndef HAVE_SIGACTION
    return nullptr;
#else
    const size_t guard_size = get_page_size();
    const size_t stack_size = get_stack_size();
    const size_t map_size = guard_size + stack_size;

    void* p = mmap(nullptr, map_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
    {
        snort::ErrorMessage("Failed to allocate alternate signal stack: %s (%d)\n", strerror(errno), errno);
        return nullptr;
    }

    uint8_t* alt_signal_stack = static_cast<uint8_t*>(p);

    if (mprotect(alt_signal_stack, guard_size, PROT_NONE) != 0)
    {
        snort::ErrorMessage("Failed to protect alternate signal stack guard page: %s (%d)\n",
            strerror(errno), errno);
        munmap(alt_signal_stack, map_size);
        return nullptr;
    }

    stack_t ss { };
    ss.ss_sp = alt_signal_stack + guard_size;
    ss.ss_size = stack_size;
    ss.ss_flags = 0;

    if (sigaltstack(&ss, NULL) != 0)
    {
        snort::ErrorMessage("Failed to initialize alternate signal stack: %s (%d)\n", strerror(errno), errno);
        munmap(alt_signal_stack, map_size);
        alt_signal_stack = nullptr;
    }

    return alt_signal_stack;
#endif
}

static void term_alt_signal_stack(uint8_t*& alt_signal_stack)
{
#ifndef HAVE_SIGACTION
    (void)alt_signal_stack;
#else
    if (!alt_signal_stack)
        return;

    stack_t ss { };
    ss.ss_flags = SS_DISABLE;
    if (sigaltstack(&ss, nullptr) != 0)
        return;

    munmap(alt_signal_stack, get_page_size() + get_stack_size());
    alt_signal_stack = nullptr;
#endif
}

#endif
