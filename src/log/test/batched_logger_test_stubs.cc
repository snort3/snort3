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
// batched_logger_test_stubs.cc author Shashikant Lad <shaslad@cisco.com>

// Stubs for batched_logger.cc dependencies that the LogBatch / BatchQueue /
// LogType unit tests do not exercise.
//
// Tried including the real main/snort_config.h / main/thread_config.h here
// instead of re-declaring local copies: it fails to build in this target
// (CMakeLists.txt's add_cpputest(batched_logger_test ...) does not depend on
// the generation step that produces build/.../framework/api_options.h, which
// framework/inspector.h pulls in transitively via snort_config.h). Reverted
// to local re-declarations. This is a known, accepted ODR-technically-UB
// tradeoff: these declarations must keep matching the real ones exactly in
// the function signatures the linker resolves by mangled name; no code ever
// constructs these types or accesses a member by offset across the two TUs.
#include <cstddef>
#include <cstdint>
#include <string>

class ControlConn;
enum SThreadType : int;

namespace snort
{
class AnalyzerCommand;
class ThreadConfig
{
public:
    void implement_thread_affinity(SThreadType, unsigned int);
    void implement_named_thread_affinity(const std::string&);
};

class SnortConfig
{
public:
    static const SnortConfig* get_conf();
    static uint32_t logging_flags;
    static thread_local bool log_quiet_bypassed;
};
const SnortConfig* SnortConfig::get_conf() { return nullptr; }
uint32_t SnortConfig::logging_flags = 0;
thread_local bool SnortConfig::log_quiet_bypassed = false;

void main_broadcast_command(AnalyzerCommand*, ControlConn*) { }

// keep the unit tests on the batched (packet-thread) path
SThreadType get_thread_type() { return static_cast<SThreadType>(1); }

// cppcheck-suppress functionStatic ; stub must match the non-static ThreadConfig declaration
void ThreadConfig::implement_thread_affinity(SThreadType, unsigned int) { }
// cppcheck-suppress functionStatic ; stub must match the non-static ThreadConfig declaration
void ThreadConfig::implement_named_thread_affinity(const std::string&) { }
} // namespace snort

class Periodic
{
public:
    static void register_handler(void (*)(void*), void*, uint16_t, uint32_t);
    static void unregister_handler(void (*)(void*));
};
void Periodic::register_handler(void (*)(void*), void*, uint16_t, uint32_t) { }
void Periodic::unregister_handler(void (*)(void*)) { }

extern "C"
{
struct pcre2_real_code_8;
struct pcre2_real_match_data_8;
typedef struct pcre2_real_code_8 pcre2_code_8;
typedef struct pcre2_real_match_data_8 pcre2_match_data_8;

pcre2_code_8* pcre2_compile_8(const unsigned char*, size_t, uint32_t, int*, size_t*, void*)
{ return nullptr; }
pcre2_match_data_8* pcre2_match_data_create_from_pattern_8(const pcre2_code_8*, void*)
{ return nullptr; }
int pcre2_match_8(const pcre2_code_8*, const unsigned char*, size_t, size_t, uint32_t,
    pcre2_match_data_8*, void*) { return -1; }
void pcre2_match_data_free_8(pcre2_match_data_8*) { }
void pcre2_code_free_8(pcre2_code_8*) { }
}
