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
// backtrace_test.cc author Mykola Korniichuk <mkorniic@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "helpers/backtrace.h"

#include <cstring>
#include <cstdio>

#if defined(HAVE_LIBUNWIND) && defined(__linux__)
#include <csignal>
#include <ucontext.h>
#endif

#if defined(HAVE_LIBUNWIND) && \
    (defined(CPU_REGISTERS_DARWIN_X86_64) || defined(CPU_REGISTERS_DARWIN_ARM64))
#include <csignal>
#include <sys/time.h>
#include <sys/ucontext.h>
#endif

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

TEST_GROUP(backtrace)
{
};

TEST(backtrace, negative_error_code_preserves_sign)
{
    const int error = -10;
    char output[128];
    SigSafePrinter printer(output, sizeof(output));
    printer.printf("unw_get_proc_name failed: %s (%d)",
        "no unwind info found", static_cast<int64_t>(error));
    STRCMP_EQUAL("unw_get_proc_name failed: no unwind info found (-10)", output);
}

#ifdef HAVE_LIBUNWIND
static constexpr unsigned hex_width = sizeof(unw_word_t) * 2;

TEST(backtrace, register_values_preserve_full_width)
{
    unsigned ids[3];
    unsigned count = 0;
    for (unsigned id = 0; count < 3; ++id)
    {
        if (id == static_cast<unsigned>(cpu_registers_platform::stack_pointer) ||
            id == static_cast<unsigned>(cpu_registers_platform::instruction_pointer))
            continue;
        ids[count++] = id;
    }
    const uint64_t values[] = { 0, UINT64_C(0x8000000000001234), UINT64_MAX };
    CpuRegisters registers;
    for (unsigned index = 0; index < 3; ++index)
        CHECK_TRUE(registers.append({ values[index], ids[index] }));
    char output[512];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    char heading[80];
    snprintf(heading, sizeof(heading), "== CPU Registers (arch=%s) ==\n",
        cpu_registers_platform::architecture);
    STRCMP_CONTAINS(heading, output);
    for (unsigned index = 0; index < 3; ++index)
    {
        char expected[80];
        snprintf(expected, sizeof(expected), "r%u=0x%0*llx\n", index + 1,
            static_cast<int>(hex_width), static_cast<unsigned long long>(values[index]));
        STRCMP_CONTAINS(expected, output);
    }
    STRCMP_CONTAINS("== End CPU Registers ==\n\n", output);
}

TEST(backtrace, failed_read_is_not_reported_as_zero)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ std::nullopt,
        static_cast<unsigned>(cpu_registers_platform::stack_pointer) }));
    CHECK_TRUE(registers.append({ 42,
        static_cast<unsigned>(cpu_registers_platform::instruction_pointer) }));
    char output[256];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    STRCMP_CONTAINS(hex_width == 8
        ? "sp=unavailable\npc=0x0000002a\n== End CPU Registers ==\n\n"
        : "sp=unavailable\npc=0x000000000000002a\n== End CPU Registers ==\n\n", output);
}

TEST(backtrace, small_buffer_is_terminated)
{
    CpuRegisters registers;
    char output[8];
    CHECK_EQUAL(0, registers.size());
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    CHECK_EQUAL(sizeof(output) - 1, strlen(output));
    CHECK_EQUAL('\0', output[sizeof(output) - 1]);
}

TEST(backtrace, pointer_registers_have_names_without_consuming_numbers)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ 42,
        static_cast<unsigned>(cpu_registers_platform::stack_pointer) }));
    CHECK_TRUE(registers.append({ std::nullopt,
        static_cast<unsigned>(cpu_registers_platform::instruction_pointer) }));
    CHECK_TRUE(registers.append({ 84, 127 }));
    char output[512];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    char expected[160];
    snprintf(expected, sizeof(expected), "sp=0x%0*llx\npc=unavailable\nr%u=0x%0*llx\n",
        static_cast<int>(hex_width), 42ULL, 1U,
        static_cast<int>(hex_width), 84ULL);
    STRCMP_CONTAINS(expected, output);
    registers = {};
    CHECK_TRUE(registers.append({ std::nullopt,
        static_cast<unsigned>(cpu_registers_platform::stack_pointer) }));
    CHECK_TRUE(registers.append({ 42,
        static_cast<unsigned>(cpu_registers_platform::instruction_pointer) }));
    char reverse_output[512];
    SigSafePrinter reverse_printer(reverse_output, sizeof(reverse_output));
    print_cpu_registers(reverse_printer, registers);
    STRCMP_CONTAINS(hex_width == 8
        ? "sp=unavailable\npc=0x0000002a\n"
        : "sp=unavailable\npc=0x000000000000002a\n", reverse_output);
}

TEST(backtrace, full_register_block_is_not_truncated)
{
    CHECK_EQUAL(32, CpuRegisters::probe_limit);
    CpuRegisters registers;
    for (unsigned id = 0; id < CpuRegisters::capacity; ++id)
        CHECK_TRUE(registers.append({ UINT64_MAX, 127 + id }));
    char output[4096];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    STRCMP_CONTAINS("== End CPU Registers ==\n\n", output);
    unsigned entries = 0;
    const char* position = output;
    while ((position = strstr(position, "=0xffffffffffffffff\n")))
    {
        ++entries;
        ++position;
    }
    CHECK_EQUAL(CpuRegisters::capacity, entries);
    for (unsigned index = 1; index <= CpuRegisters::capacity; ++index)
    {
        char expected[80];
        snprintf(expected, sizeof(expected), "\nr%u=0xffffffffffffffff\n",
            index);
        STRCMP_CONTAINS(expected, output);
    }
}

TEST(backtrace, generic_registers_store_ids)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ UINT64_MAX, 127 }));
    CHECK_TRUE(registers.append({ UINT64_MAX, 128 }));
    CHECK_EQUAL(2, registers.size());
    CHECK_EQUAL(127, registers[0].id);
    CHECK_EQUAL(128, registers[1].id);
    char output[512];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    if constexpr (cpu_registers_platform::best_effort)
    {
        char notice[80];
        snprintf(notice, sizeof(notice), "best-effort: probing register IDs below %u\n",
            CpuRegisters::probe_limit);
        STRCMP_CONTAINS(notice, output);
    }
    else
        CHECK_TRUE(strstr(output, "best-effort:") == nullptr);
    STRCMP_CONTAINS("r1=0xffffffffffffffff\n", output);
    STRCMP_CONTAINS("r2=0xffffffffffffffff\n", output);
}

TEST(backtrace, sparse_register_labels_are_consecutive)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ 42,
        static_cast<unsigned>(cpu_registers_platform::instruction_pointer) }));
    CHECK_TRUE(registers.append({ 84,
        static_cast<unsigned>(cpu_registers_platform::stack_pointer) }));
    CHECK_TRUE(registers.append({ UINT64_MAX, 127 }));
    CHECK_TRUE(registers.append({ UINT64_MAX, 129 }));
    char output[512];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
    STRCMP_CONTAINS("r1=0xffffffffffffffff\nr2=0xffffffffffffffff\n", output);

    CpuRegisters skipped_probe;
    CHECK_TRUE(skipped_probe.append(registers[0]));
    CHECK_TRUE(skipped_probe.append(registers[1]));
    CHECK_TRUE(skipped_probe.append(registers[3]));
    char skipped_output[512];
    SigSafePrinter skipped_printer(skipped_output, sizeof(skipped_output));
    print_cpu_registers(skipped_printer, skipped_probe);
    STRCMP_CONTAINS("r1=0xffffffffffffffff\n", skipped_output);
    CHECK_TRUE(strstr(skipped_output, "r2=") == nullptr);
}

TEST(backtrace, generic_registers_preserve_portable_registers_and_fit_capacity)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ 42, static_cast<unsigned>(UNW_REG_IP) }));
    CHECK_TRUE(registers.append({ 84, static_cast<unsigned>(UNW_REG_SP) }));
    for (unsigned id = 0; id < CpuRegisters::capacity - 2; ++id)
        CHECK_TRUE(registers.append({ id, id }));
    CHECK_EQUAL(CpuRegisters::capacity, registers.size());
    CHECK_EQUAL(static_cast<unsigned>(UNW_REG_IP), registers[0].id);
    CHECK_EQUAL(static_cast<unsigned>(UNW_REG_SP), registers[1].id);
    CHECK_EQUAL(CpuRegisters::capacity - 3, registers[registers.size() - 1].id);
    CHECK_FALSE(registers.append({ std::nullopt }));
    CHECK_FALSE(registers.append({ 99, 128 }));
    CHECK_EQUAL(CpuRegisters::capacity, registers.size());
    CHECK_EQUAL(CpuRegisters::capacity - 3, registers[registers.size() - 1].id);
    CHECK_TRUE(registers[registers.size() - 1].value.has_value());
    CHECK_EQUAL(CpuRegisters::capacity - 3, *registers[registers.size() - 1].value);
}

TEST(backtrace, register_ids_survive_snapshot_copy)
{
    CpuRegisters registers;
    CHECK_TRUE(registers.append({ 42, 127 }));
    CHECK_TRUE(registers.append({ std::nullopt, 128 }));
    CHECK_TRUE(registers.append({ 0, 129 }));
    const auto copy = registers;
    registers = {};
    CHECK_TRUE(registers.append({ 7, 7 }));
    CHECK_EQUAL(127, copy[0].id);
    CHECK_TRUE(copy[0].value.has_value());
    CHECK_EQUAL(42, *copy[0].value);
    CHECK_FALSE(copy[1].value.has_value());
    CHECK_TRUE(copy[2].value.has_value());
    CHECK_EQUAL(0, *copy[2].value);
}

#if defined(CPU_REGISTERS_DARWIN_ARM64) || defined(CPU_REGISTERS_DARWIN_X86_64) || \
    (defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)))
static char signal_output[32768];
static CpuRegisters expected_registers;
static volatile sig_atomic_t context_captured = 0;

static void capture_signal_registers(int, siginfo_t*, void* raw_context)
{
    const auto& context = *static_cast<ucontext_t*>(raw_context);
#if defined(CPU_REGISTERS_DARWIN_ARM64)
    const auto& state = context.uc_mcontext->__ss;
    for (unsigned index = 0; index < 29; ++index)
        expected_registers.append({ state.__x[index] });
    expected_registers.append({ __darwin_arm_thread_state64_get_fp(state) });
    expected_registers.append({ __darwin_arm_thread_state64_get_lr(state) });
    expected_registers.append({ __darwin_arm_thread_state64_get_sp(state) });
    expected_registers.append({ __darwin_arm_thread_state64_get_pc(state) });
#elif defined(CPU_REGISTERS_DARWIN_X86_64)
    const auto& state = context.uc_mcontext->__ss;
    const uint64_t values[] =
    {
        state.__rax, state.__rbx, state.__rcx, state.__rdx,
        state.__rsi, state.__rdi, state.__rbp, state.__rsp,
        state.__r8, state.__r9, state.__r10, state.__r11,
        state.__r12, state.__r13, state.__r14, state.__r15, state.__rip
    };
    for (const auto value : values)
        expected_registers.append({ value });
#elif defined(__x86_64__)
    static constexpr int ids[] =
    {
        REG_RAX, REG_RBX, REG_RCX, REG_RDX, REG_RSI, REG_RDI, REG_RBP, REG_RSP,
        REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP
    };
    for (unsigned index = 0; index < sizeof(ids) / sizeof(ids[0]); ++index)
        expected_registers.append(
            { static_cast<uint64_t>(context.uc_mcontext.gregs[ids[index]]) });
#else
    for (unsigned index = 0; index < 31; ++index)
        expected_registers.append({ context.uc_mcontext.regs[index] });
    expected_registers.append({ context.uc_mcontext.sp });
    expected_registers.append({ context.uc_mcontext.pc });
#endif
    SigSafePrinter printer(signal_output, sizeof(signal_output));
    print_backtrace(printer, raw_context);
    context_captured = 1;
}

#ifdef __APPLE__
__attribute__((noinline)) static int wait_for_signal_context(struct itimerval& previous_timer)
{
    struct itimerval timer = {};
    timer.it_value.tv_usec = 10000;
    const int result = setitimer(ITIMER_REAL, &timer, &previous_timer);
    if (result != 0)
        return result;

    for (unsigned iteration = 0; iteration < 1000000000 && !context_captured; ++iteration)
        __asm__ volatile("" ::: "memory");
    return result;
}
#endif

TEST(backtrace, signal_frame_registers_match_kernel_context)
{
    struct sigaction action = {};
    struct sigaction previous = {};
    action.sa_sigaction = capture_signal_registers;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    expected_registers = {};
    signal_output[0] = '\0';
    context_captured = 0;
#ifdef __APPLE__
    CHECK_EQUAL(0, sigaction(SIGALRM, &action, &previous));
    struct itimerval previous_timer = {};
    const int result = wait_for_signal_context(previous_timer);
    struct itimerval disabled_timer = {};
    const int disable_result = setitimer(ITIMER_REAL, &disabled_timer, nullptr);
    const int restored = sigaction(SIGALRM, &previous, nullptr);
    const int restore_timer_result = result == 0
        ? setitimer(ITIMER_REAL, &previous_timer, nullptr) : 0;
#else
    CHECK_EQUAL(0, sigaction(SIGSEGV, &action, &previous));
    const int result = raise(SIGSEGV);
    // cppcheck-suppress unreachableCode
    const int restored = sigaction(SIGSEGV, &previous, nullptr);
#endif
    CHECK_EQUAL(0, restored);
    CHECK_EQUAL(0, result);
    CHECK_EQUAL(1, context_captured);
    CHECK_EQUAL(sizeof(cpu_registers_platform::ids) / sizeof(cpu_registers_platform::ids[0]),
        expected_registers.size());
#ifdef __APPLE__
    CHECK_EQUAL(0, disable_result);
    CHECK_EQUAL(0, restore_timer_result);
    CHECK_TRUE(expected_registers[expected_registers.size() - 1].value.has_value());
    char first_frame[80];
    snprintf(first_frame, sizeof(first_frame), "  #0 0x%llx in ",
        static_cast<unsigned long long>(*expected_registers[expected_registers.size() - 1].value));
    STRCMP_CONTAINS(first_frame, signal_output);
    STRCMP_CONTAINS("  #1 ", signal_output);
    STRCMP_CONTAINS("wait_for_signal_context", signal_output);
    STRCMP_CONTAINS("testBody", signal_output);
#endif
    char heading[80];
    snprintf(heading, sizeof(heading), "== CPU Registers (arch=%s) ==\n",
        cpu_registers_platform::architecture);
    STRCMP_CONTAINS(heading, signal_output);
    unsigned register_number = 0;
    for (unsigned index = 0; index < expected_registers.size(); ++index)
    {
        const auto& reg = expected_registers[index];
        CHECK_TRUE(reg.value.has_value());
        char expected[80];
        const unsigned id = static_cast<unsigned>(cpu_registers_platform::ids[index]);
        const char* name = id == static_cast<unsigned>(cpu_registers_platform::stack_pointer)
            ? "sp" : id == static_cast<unsigned>(cpu_registers_platform::instruction_pointer)
            ? "pc" : nullptr;
        if (name)
            snprintf(expected, sizeof(expected), "%s=0x%0*llx\n", name,
                static_cast<int>(hex_width), static_cast<unsigned long long>(*reg.value));
        else
            snprintf(expected, sizeof(expected), "r%u=0x%0*llx\n", ++register_number,
                static_cast<int>(hex_width), static_cast<unsigned long long>(*reg.value));
        STRCMP_CONTAINS(expected, signal_output);
    }
    STRCMP_CONTAINS("== End CPU Registers ==\n", signal_output);
}
#endif

TEST(backtrace, collects_native_registers)
{
    unw_context_t context;
    unw_cursor_t cursor;
    CHECK_EQUAL(0, unw_getcontext(&context));
    CHECK_EQUAL(0, unw_init_local(&cursor, &context));
    const auto registers = collect_cpu_registers(cursor);
    char output[4096];
    SigSafePrinter printer(output, sizeof(output));
    print_cpu_registers(printer, registers);
#if defined(__x86_64__)
    STRCMP_CONTAINS("== CPU Registers (arch=x86_64) ==\n", output);
    CHECK_EQUAL(17, registers.size());
    CHECK_EQUAL(UNW_X86_64_RIP, registers[16].id);
    CHECK_TRUE(registers[16].value.has_value());
#elif defined(__aarch64__)
    STRCMP_CONTAINS("== CPU Registers (arch=aarch64) ==\n", output);
    CHECK_EQUAL(33, registers.size());
    CHECK_EQUAL(UNW_AARCH64_PC, registers[32].id);
    CHECK_TRUE(registers[32].value.has_value());
#endif
}
#else
TEST(backtrace, backtrace_without_libunwind_produces_no_output)
{
    char output[128];
    SigSafePrinter printer(output, sizeof(output));
    print_backtrace(printer);
    STRCMP_EQUAL("", output);
}
#endif

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
