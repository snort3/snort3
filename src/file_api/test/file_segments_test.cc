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

// file_segments_test.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string>

#include "detection/detection_engine.h"
#include "file_api/file_lib.h"
#include "file_api/file_segment.h"
#include "flow/flow.h"
#include "trace/trace_api.h"

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

using namespace snort;

static uint64_t s_file_size = 10000;

THREAD_LOCAL const Trace* file_trace = nullptr;

namespace snort
{
Packet* DetectionEngine::get_current_packet() { return nullptr; }
void trace_vprintf(const char*, TraceLevel, const char*, const Packet*, const char*, va_list) { }
uint8_t TraceApi::get_constraints_generation() { return 0; }
void TraceApi::filter(const Packet&) { }
FileInfo::~FileInfo() = default;
// cppcheck-suppress functionStatic ; stub must match the real member declaration
uint64_t FileInfo::get_file_size() const { return s_file_size; }
FileContext::FileContext() { }
FileContext::~FileContext() = default;
// cppcheck-suppress functionStatic ; stub must match the real member declaration
bool FileContext::process(Packet*, const uint8_t*, int, FilePosition, FilePolicyBase*)
{ return true; }
Flow::Flow() = default;
Flow::~Flow() = default;
// cppcheck-suppress functionStatic ; stub must match the real member declaration
void FlowStash::reset() { }
FlowDataStore::~FlowDataStore() = default;
}

// The stubbed ~Flow skips its leak check, so each test checks the baseline itself
static Flow* s_flow = nullptr;
static size_t s_base = 0;
static const std::string s_piece(100, 'x');

static const uint8_t* piece_data()
{ return reinterpret_cast<const uint8_t*>(s_piece.data()); }

static size_t piece_mem()
{ return sizeof(FileSegment) + sizeof(std::string) + s_piece.capacity() + 1; }

TEST_GROUP(file_segments_mem)
{
    void setup() override
    {
        s_flow = new Flow;
        s_base = s_flow->get_mem_usage();
    }

    void teardown() override
    {
        CHECK_EQUAL(s_base, s_flow->get_mem_usage());
        delete s_flow;
        s_flow = nullptr;
    }
};

TEST(file_segments_mem, out_of_order_pieces_are_charged_until_drained)
{
    FileContext ctx;
    FileSegments segs(&ctx, s_flow);

    segs.process(nullptr, piece_data(), s_piece.size(), 200, nullptr);
    CHECK_EQUAL(s_base + piece_mem(), s_flow->get_mem_usage());
    segs.process(nullptr, piece_data(), s_piece.size(), 100, nullptr);
    segs.process(nullptr, piece_data(), s_piece.size(), 500, nullptr);
    CHECK_EQUAL(s_base + 3 * piece_mem(), s_flow->get_mem_usage());

    // filling the gap at 0 drains 100 and 200; 500 stays queued
    segs.process(nullptr, piece_data(), s_piece.size(), 0, nullptr);
    CHECK_EQUAL(s_base + piece_mem(), s_flow->get_mem_usage());

    segs.clear();
}

TEST(file_segments_mem, clear_and_destroy_release_queued_pieces)
{
    FileContext ctx;
    {
        FileSegments segs(&ctx, s_flow);
        segs.process(nullptr, piece_data(), s_piece.size(), 1000, nullptr);
        segs.process(nullptr, piece_data(), s_piece.size(), 2000, nullptr);
        segs.clear();
        CHECK_EQUAL(s_base, s_flow->get_mem_usage());

        segs.process(nullptr, piece_data(), s_piece.size(), 3000, nullptr);
        CHECK_EQUAL(s_base + piece_mem(), s_flow->get_mem_usage());
    }
    // the destructor releases what is still queued; teardown checks the baseline
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
