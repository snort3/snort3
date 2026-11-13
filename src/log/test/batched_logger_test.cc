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
// batched_logger_test.cc author Shashikant Lad <shaslad@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "../batched_logger.h"

#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

using namespace BatchedLogger;

// Tests target self-contained pieces of the batched logger: LogBatch defaults,
// BatchQueue (push/pop/overwrite/wait_until_idle/reinit_for_fork) and the
// LogType bitmask groupings. LogBuffer / BatchedLogManager exercise the full
// SnortConfig + ThreadConfig + writer thread stack and are covered by the
// functional test suite.

//-------------------------------------------------------------------------
// LogBatch defaults and LogType masks
//-------------------------------------------------------------------------

TEST_GROUP(BatchedLoggerTypes) { };

TEST(BatchedLoggerTypes, LogBatchDefaults)
{
    LogBatch b;
    LONGS_EQUAL(0, b.size);
    POINTERS_EQUAL(nullptr, b.fh);
    CHECK_FALSE(b.use_syslog);
    CHECK_FALSE(b.is_control_message);
    CHECK_EQUAL(LOG_TYPE_NONE, b.log_types);
    CHECK_EQUAL(0u, b.data.size());
}

TEST(BatchedLoggerTypes, LogTypeQuietSuppressibleMaskCovers)
{
    CHECK(LOG_TYPE_QUIET_SUPPRESSIBLE & LOG_MESSAGE);
    CHECK(LOG_TYPE_QUIET_SUPPRESSIBLE & CONFIG_LOGGER);
    CHECK(LOG_TYPE_QUIET_SUPPRESSIBLE & PACKET_TRACER);
}

TEST(BatchedLoggerTypes, LogTypeQuietSuppressibleExcludesErrors)
{
    CHECK_FALSE(LOG_TYPE_QUIET_SUPPRESSIBLE & WARNING_MESSAGE);
    CHECK_FALSE(LOG_TYPE_QUIET_SUPPRESSIBLE & ERROR_MESSAGE);
    CHECK_FALSE(LOG_TYPE_QUIET_SUPPRESSIBLE & FATAL_ERROR);
}

TEST(BatchedLoggerTypes, LogTypeErrorMaskCovers)
{
    CHECK(LOG_TYPE_ERRORS & WARNING_MESSAGE);
    CHECK(LOG_TYPE_ERRORS & ERROR_MESSAGE);
    CHECK(LOG_TYPE_ERRORS & FATAL_ERROR);
}

//-------------------------------------------------------------------------
// BatchQueue
//-------------------------------------------------------------------------

TEST_GROUP(BatchedLoggerBatchQueue)
{
    BatchQueue* q = nullptr;

    void setup() override
    {
        q = new BatchQueue();
    }
    void teardown() override
    {
        delete q;
    }
};

static LogBatch make_batch(const char* s, uint64_t types = LOG_MESSAGE)
{
    LogBatch b;
    size_t n = strlen(s);
    b.data.assign(s, s + n);
    b.size = n;
    b.fh = stdout;
    b.use_syslog = false;
    b.is_control_message = false;
    b.log_types = types;
    return b;
}

TEST(BatchedLoggerBatchQueue, EmptyOnConstruction)
{
    CHECK_TRUE(q->empty());
}

TEST(BatchedLoggerBatchQueue, PushPopRoundTrip)
{
    q->push(make_batch("hello"));
    CHECK_FALSE(q->empty());

    LogBatch out;
    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(5, out.size);
    CHECK_EQUAL(0, memcmp(out.data.data(), "hello", 5));

    // pop() flips processing=true; mark_done resets it before idle check
    q->mark_processing_done();
    CHECK_TRUE(q->empty());
}

TEST(BatchedLoggerBatchQueue, PopOnEmptyReturnsFalse)
{
    LogBatch out;
    CHECK_FALSE(q->pop(out));
}

TEST(BatchedLoggerBatchQueue, FifoOrdering)
{
    q->push(make_batch("a"));
    q->push(make_batch("bb"));
    q->push(make_batch("ccc"));

    LogBatch out;
    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(1, out.size);
    q->mark_processing_done();

    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(2, out.size);
    q->mark_processing_done();

    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(3, out.size);
    q->mark_processing_done();

    CHECK_TRUE(q->empty());
}

TEST(BatchedLoggerBatchQueue, OverwriteIncrementsCount)
{
    uint64_t before = BatchQueue::get_overwrite_count();
    // ring is LOG_QUEUE_SIZE; one slot is always sacrificed to distinguish
    // empty from full, so overwrite kicks in after LOG_QUEUE_SIZE-1 entries
    for (size_t i = 0; i < LOG_QUEUE_SIZE; ++i)
        q->push(make_batch("x"));
    uint64_t after = BatchQueue::get_overwrite_count();
    CHECK(after >= before + 1);
}

TEST(BatchedLoggerBatchQueue, WaitUntilIdleFastPathWhenEmpty)
{
    // empty + not-processing — must return immediately without deadlocking
    auto start = std::chrono::steady_clock::now();
    q->wait_until_idle();
    auto elapsed = std::chrono::steady_clock::now() - start;
    CHECK(elapsed < std::chrono::milliseconds(100));
}

TEST(BatchedLoggerBatchQueue, WaitUntilIdleBlocksUntilDrained)
{
    q->push(make_batch("a"));

    std::thread consumer([this]() {
        // simulate writer: pop, "process", mark done
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        LogBatch out;
        if (q->pop(out))
            q->mark_processing_done();
    });

    auto start = std::chrono::steady_clock::now();
    q->wait_until_idle();
    auto elapsed = std::chrono::steady_clock::now() - start;

    consumer.join();
    CHECK_TRUE(q->empty());
    // we must have actually waited for the consumer to drain
    CHECK(elapsed >= std::chrono::milliseconds(15));
}

TEST(BatchedLoggerBatchQueue, ReinitForForkResetsState)
{
    q->push(make_batch("survivor"));
    CHECK_FALSE(q->empty());

    // simulate fork(): prepare in the parent, then the child handler
    q->prepare_for_fork();
    q->reinit_for_fork();

    CHECK_TRUE(q->empty());
    LogBatch out;
    CHECK_FALSE(q->pop(out));

    // queue must be functional again after reinit
    q->push(make_batch("after-fork"));
    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(strlen("after-fork"), out.size);
    q->mark_processing_done();
}

TEST(BatchedLoggerBatchQueue, MarkProcessingDoneSignalsIdleWaiter)
{
    q->push(make_batch("slow"));
    LogBatch out;
    CHECK_TRUE(q->pop(out));
    // queue is empty here but processing=true; wait_until_idle must block
    // until mark_processing_done is called.

    std::thread releaser([this]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        q->mark_processing_done();
    });

    auto start = std::chrono::steady_clock::now();
    q->wait_until_idle();
    auto elapsed = std::chrono::steady_clock::now() - start;

    releaser.join();
    CHECK(elapsed >= std::chrono::milliseconds(15));
}

TEST(BatchedLoggerBatchQueue, WaitForReturnsWithoutDrainingLaterBatches)
{
    uint64_t mine = q->push(make_batch("mine"));
    q->push(make_batch("later"));

    std::thread consumer([this]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        LogBatch out;
        if (q->pop(out))
            q->mark_processing_done();
    });

    q->wait_for(mine);
    consumer.join();
    // "later" is still queued: wait_for must not wait for the whole queue
    CHECK_FALSE(q->empty());
}

TEST(BatchedLoggerBatchQueue, WaitForPassesOverwrittenBatch)
{
    uint64_t dropped = q->push(make_batch("dropped"));
    for (size_t i = 1; i < LOG_QUEUE_SIZE; ++i)
        q->push(make_batch("x"));

    LogBatch out;
    CHECK_TRUE(q->pop(out));
    CHECK(out.seq > dropped);
    q->mark_processing_done();
    q->wait_for(dropped);
}

TEST(BatchedLoggerBatchQueue, ReinitForForkResetsSeq)
{
    q->push(make_batch("a"));
    q->prepare_for_fork();
    q->reinit_for_fork();
    CHECK(q->push(make_batch("b")) == 1);
    q->wait_for(0);
}

TEST(BatchedLoggerBatchQueue, PrepareThenParentKeepsQueueUsable)
{
    q->push(make_batch("before"));
    q->prepare_for_fork();
    q->parent_after_fork();

    LogBatch out;
    CHECK_TRUE(q->pop(out));
    LONGS_EQUAL(strlen("before"), out.size);
    q->mark_processing_done();
    q->push(make_batch("after"));
    CHECK_TRUE(q->pop(out));
    q->mark_processing_done();
}

TEST(BatchedLoggerBatchQueue, LastPushedIsNewestSeq)
{
    CHECK(q->last_pushed() == 0);
    q->push(make_batch("a"));
    uint64_t b = q->push(make_batch("b"));
    CHECK(q->last_pushed() == b);
}

//-------------------------------------------------------------------------
// LogBuffer
//
// append()/flush()/discard() push through BatchedLogManager's shared
// static queue and pending_buffers counter (no per-instance mocking), but
// each test's LogBuffer is stack-local and its destructor corrects any
// residual pending_buffers count, so tests can assert absolute state
// without needing access to that private queue.
//-------------------------------------------------------------------------

TEST_GROUP(BatchedLoggerLogBuffer)
{
    void teardown() override
    {
        // No writer thread runs in this binary to consume batches these
        // tests push via flush(); drain them so CppUTest's leak detector
        // doesn't flag the still-queued LogBatch allocations.
        BatchedLogManager::drain_queue_for_test();
    }
};

TEST(BatchedLoggerLogBuffer, FlushesOnDestinationChange)
{
    LogBuffer buf;
    buf.append(stdout, false, "hello", 5, LOG_MESSAGE);
    LONGS_EQUAL(5, buf.size);
    // Destination changes stdout -> stderr mid-buffer: "hello" must be
    // flushed out, not coalesced with "world" into one batch.
    buf.append(stderr, false, "world", 5, LOG_MESSAGE);
    LONGS_EQUAL(5, buf.size);
    buf.discard();
}

TEST(BatchedLoggerLogBuffer, FlushesOnTracerMembershipChange)
{
    LogBuffer buf;
    buf.append(stdout, false, "hello", 5, LOG_MESSAGE);
    LONGS_EQUAL(5, buf.size);
    // Same destination, but PacketTracer content must not share a batch
    // with non-tracer content.
    buf.append(stdout, false, "trace", 5, PACKET_TRACER);
    LONGS_EQUAL(5, buf.size);
    buf.discard();
}

TEST(BatchedLoggerLogBuffer, SyslogAppendFlushesImmediatelyAndIsNotCounted)
{
    CHECK_FALSE(BatchedLogManager::has_pending_buffers());
    LogBuffer buf;
    buf.append(stdout, true, "hello", 5, LOG_MESSAGE);
    // Flushed synchronously before append() returns...
    LONGS_EQUAL(0, buf.size);
    // ...and never observable as pending, since it can't outlive this call.
    CHECK_FALSE(BatchedLogManager::has_pending_buffers());
}

TEST(BatchedLoggerLogBuffer, DiscardDropsContentWithoutPushing)
{
    LogBuffer buf;
    buf.append(stdout, false, "hello", 5, LOG_MESSAGE);
    LONGS_EQUAL(5, buf.size);
    CHECK_TRUE(BatchedLogManager::has_pending_buffers());
    buf.discard();
    LONGS_EQUAL(0, buf.size);
    CHECK_FALSE(BatchedLogManager::has_pending_buffers());
}

TEST(BatchedLoggerLogBuffer, OversizedAppendIsNotTruncated)
{
    LogBuffer buf;
    std::vector<char> big(3 * LOG_BUFFER_THRESHOLD, 'x');
    buf.append(stdout, false, "hi", 2, LOG_MESSAGE);
    buf.append(stdout, false, big.data(), big.size(), LOG_MESSAGE);
    LONGS_EQUAL(0, buf.size);
    CHECK_FALSE(BatchedLogManager::has_pending_buffers());
    LONGS_EQUAL(2 + big.size(), BatchedLogManager::drain_queue_for_test());
}

//-------------------------------------------------------------------------

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
