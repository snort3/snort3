//--------------------------------------------------------------------------
// Copyright (C) 2025-2026 Cisco and/or its affiliates. All rights reserved.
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
// batched_logger.h author Steven Baigal <sbaigal@cisco.com>

#ifndef BATCHED_LOGGER_H
#define BATCHED_LOGGER_H

#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <memory>
#include <pthread.h>
#include <stdio.h>
#include <syslog.h>
#include <vector>
#include <thread>

namespace BatchedLogger
{

// a LogBatch carries the OR of the types it contains
enum LogType : uint64_t
{
    LOG_TYPE_NONE = 0,

    // ===== QUIET MODE SUPPRESSIBLE (suppressed with -q flag) =====

    // Core message logging (src/log/messages.h)
    LOG_MESSAGE = 1ULL << 0,              // LogMessage() - informational messages (suppressed in quiet mode)
    CONFIG_LOGGER = 1ULL << 1,            // ConfigLogger::log_*() - configuration output (suppressed in quiet mode)

    // Packet tracer (src/packet_io/)
    PACKET_TRACER = 1ULL << 2,            // PacketTracer logging (stdout suppressed in quiet mode)

    // ===== ALWAYS PRINTED (never suppressed by -q flag) =====
    // bit 3 intentionally unused (previously QUIET_MODE_SEPARATOR, a non-type marker)

    // Error/Warning logging (src/log/messages.h)
    WARNING_MESSAGE = 1ULL << 4,          // WarningMessage() - warnings to stderr/syslog
    ERROR_MESSAGE = 1ULL << 5,            // ErrorMessage() - errors to stderr/syslog
    FATAL_ERROR = 1ULL << 6,              // FatalError() - fatal errors, terminates program

    // Parser logging (src/log/messages.h) - NEVER uses batched logger
    PARSE_ERROR = 1ULL << 7,              // ParseError() - configuration parsing errors
    PARSE_WARNING = 1ULL << 8,            // ParseWarning() - configuration parsing warnings
    RELOAD_ERROR = 1ULL << 9,             // ReloadError() - reload errors
    PARSE_ABORT = 1ULL << 10,             // ParseAbort() - fatal parsing errors

    // Trace system (src/trace/) - Conditionally uses batched logger
    TRACE_LOG = 1ULL << 11,               // trace_log/trace_print() - trace messages
    TRACE_LOGF = 1ULL << 12,              // trace_logf/trace_printf() - formatted trace
    DEBUG_LOG = 1ULL << 13,               // debug_log() - debug-only trace (DEBUG_MSGS)
    DEBUG_LOGF = 1ULL << 14,              // debug_logf() - debug-only formatted trace

    // Alert loggers with mixed output (src/loggers/) - NEVER use batched logger
    ALERT_FAST = 1ULL << 15,              // alert_fast.cc - fast alert format (file or stdout)
    ALERT_FULL = 1ULL << 16,              // alert_full.cc - full alert details (file or stdout)
    ALERT_SYSLOG = 1ULL << 17,            // alert_syslog.cc - syslog alerts
    ALERT_UNIXSOCK = 1ULL << 18,          // alert_unixsock.cc - Unix socket alerts

    // Standard I/O - NEVER uses batched logger
    PRINTF = 1ULL << 19,                  // printf() - standard output
    FPRINTF = 1ULL << 20,                 // fprintf() - file output
    STD_COUT = 1ULL << 21,                // std::cout - C++ output stream
    STD_CERR = 1ULL << 22,                // std::cerr - C++ error stream

    // System logging - NEVER uses batched logger (when direct)
    SYSLOG_DIRECT = 1ULL << 23,           // Direct syslog() calls

    // AppID logging - Conditionally uses batched logger (via trace)
    APPID_LOG = 1ULL << 24,               // appid_log() - AppID subsystem

    // Specialized logging with mixed output
    EVENT_TRACE = 1ULL << 26,             // Event tracing (detection events)
    DETECT_TRACE = 1ULL << 27,            // Detection engine tracing
    RNA_LOGGER = 1ULL << 28,              // RNA (Real-time Network Awareness)
    PROFILER = 1ULL << 29,                // Performance profiling output

    // Utility
    SAFEC_ERROR = 1ULL << 30,             // log_safec_error() - SafeC library errors
    CONTROL_LOG = 1ULL << 31,             // Control channel logging
    STATS_LOG = 1ULL << 32,               // Statistics output

    // ===== FILE-ONLY LOGGING (guaranteed to only write to files) =====

    // Text logging infrastructure (src/log/text_log.h) - NEVER uses batched logger
    TEXT_LOG = 1ULL << 33,                // TextLog_* functions - direct file I/O

    // File-only alert loggers (src/loggers/)
    ALERT_CSV = 1ULL << 34,               // alert_csv.cc - CSV format alerts to file
    ALERT_JSON = 1ULL << 35,              // alert_json.cc - JSON format alerts to file
    LOG_PCAP = 1ULL << 36,                // log_pcap.cc - PCAP file logging
    UNIFIED2 = 1ULL << 37,                // unified2.cc - Unified2 binary format file

    // File-only specialized logging
    FILE_LOG = 1ULL << 38                 // File inspection logging to files
};

constexpr uint64_t LOG_TYPE_QUIET_SUPPRESSIBLE = LOG_MESSAGE | CONFIG_LOGGER | PACKET_TRACER;
constexpr uint64_t LOG_TYPE_ERRORS = WARNING_MESSAGE | ERROR_MESSAGE | FATAL_ERROR;
constexpr uint64_t LOG_TYPE_PARSER = PARSE_ERROR | PARSE_WARNING | RELOAD_ERROR | PARSE_ABORT;
constexpr uint64_t LOG_TYPE_TRACE = TRACE_LOG | TRACE_LOGF | DEBUG_LOG | DEBUG_LOGF;
constexpr uint64_t LOG_TYPE_ALERTS = ALERT_FAST | ALERT_FULL | ALERT_SYSLOG | ALERT_UNIXSOCK | ALERT_CSV | ALERT_JSON;
constexpr uint64_t LOG_TYPE_FILE_ONLY = TEXT_LOG | ALERT_CSV | ALERT_JSON | LOG_PCAP | UNIFIED2 | FILE_LOG;

const size_t LOG_BUFFER_THRESHOLD = 8192;
const size_t LOG_QUEUE_SIZE = 8192;
const std::chrono::milliseconds LOG_TIME_THRESHOLD(10);

struct LogBatch
{
    std::vector<char> data;
    size_t size = 0;
    FILE* fh = nullptr;  // must outlive the queue entry: stdout or stderr only
    bool use_syslog = false;
    bool is_control_message = false;
    uint64_t log_types = LOG_TYPE_NONE;
    uint64_t seq = 0;
    uint64_t filter_gen = 0;  // control messages only
};

class LogBuffer
{
public:
    char buffer[LOG_BUFFER_THRESHOLD];
    size_t size = 0;
    std::chrono::steady_clock::time_point last_flush_time = std::chrono::steady_clock::now();

    // ~LogBuffer() only drops the pending_buffers count; it does not flush
    ~LogBuffer();

    void append(FILE* out_fh, bool out_use_syslog, const char* msg, size_t len, LogType log_type = LOG_MESSAGE);
    void flush();
    void discard();
    static void send_control_message(const char* msg, size_t len, uint64_t gen);
private:
    FILE* fh = nullptr;
    bool use_syslog = true;
    uint64_t log_types = LOG_TYPE_NONE;
    bool counted = false;  // this non-empty streak is counted in pending_buffers
};

struct QueueSync
{
    QueueSync();
    pthread_mutex_t mtx;
    pthread_cond_t cv;
    pthread_cond_t idle_cv;
    std::unique_ptr<QueueSync> inherited;  // replaced across fork(); never freed in the child
};

class BatchQueue
{
private:
    std::vector<LogBatch> buffer;
    size_t head = 0;
    size_t tail = 0;
    std::unique_ptr<QueueSync> sync;
    std::unique_ptr<QueueSync> spare;  // only set between fork() prepare and parent/child
    bool processing = false;
    uint64_t pushed_seq = 0;
    uint64_t current_seq = 0;
    uint64_t done_seq = 0;
    static std::atomic<uint64_t> overwrite_count;

public:
    BatchQueue();

    uint64_t push(LogBatch&& batch);
    bool pop(LogBatch& batch);
    void mark_processing_done();
    void wait();
    bool empty() const;
    void wait_until_idle();
    uint64_t last_pushed() const;
    void wait_for(uint64_t seq);  // until batch seq and all before it are written
    void prepare_for_fork();
    void parent_after_fork();
    void reinit_for_fork();
    static uint64_t get_overwrite_count() { return overwrite_count.load(); }
};

class BatchedLogManager
{
public:
    static void init();
    static void shutdown();
    static void log(FILE* fh, bool use_syslog, const char* msg, size_t len, LogType log_type = LogType::LOG_MESSAGE);
    static void log(FILE* fh, bool use_syslog, const char* format, va_list& ap, LogType log_type = LogType::LOG_MESSAGE);
    static void flush_thread_buffers();
    // ordering boundary: wait until everything queued so far is written
    static void flush_and_wait();
    static void push_batch(LogBatch&& batch);
    static void set_filter(const std::string& filter);
    // run on the main thread once the tracer stop-after-match limit is hit
    static void set_trace_limit_handler(void (*handler)());
    // main thread only
    static void apply_pending_trace_limit();
    static void start_periodic_flush();
    static void stop_periodic_flush();
    static void handle_forked_child();
    static void prepare_queue_for_fork() { queue.prepare_for_fork(); }
    static void queue_unlock_after_fork() { queue.parent_after_fork(); }
    // call from normal context in the forked child; starts a new writer thread
    static void restart_after_fork();
    static bool is_running() { return running.load(); }
    // test-only: the unit test binary runs no writer thread; returns bytes drained
    static size_t drain_queue_for_test()
    {
        LogBatch b;
        size_t bytes = 0;
        while (queue.pop(b))
            bytes += b.size;
        queue.mark_processing_done();
        return bytes;
    }
    static bool has_pending_buffers()
    { return pending_buffers.load(std::memory_order_acquire) != 0; }

private:
    friend class LogBuffer;

    // threads with unflushed output; lets the periodic tick skip an idle broadcast
    static std::atomic<unsigned> pending_buffers;

    static thread_local LogBuffer buffer;
    static BatchQueue queue;
    static std::unique_ptr<std::thread> writer_thread;
    static std::atomic<bool> running;

    static void writer_thread_func();
    static void print_batch(const LogBatch& batch);
};

} // namespace BatchedLogger

#endif // BATCHED_LOGGER_H
