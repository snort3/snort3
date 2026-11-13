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
// batched_logger.cc author Steven Baigal <sbaigal@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "batched_logger.h"

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <sched.h>

#include "control/control.h"

#include "log/messages.h"
#include "main/analyzer_command.h"
#include "main/snort_config.h"
#include "main/thread.h"
#include "main/thread_config.h"
#include "time/periodic.h"
#include "utils/snort_pcre.h"
#include "utils/util.h"

#define LOG_BYTE_LIMIT 4096

namespace BatchedLogger
{

thread_local LogBuffer BatchedLogManager::buffer;
BatchQueue BatchedLogManager::queue;
std::unique_ptr<std::thread> BatchedLogManager::writer_thread;
std::atomic<bool> BatchedLogManager::running(false);
std::atomic<unsigned> BatchedLogManager::pending_buffers(0);
std::atomic<uint64_t> BatchQueue::overwrite_count(0);

static std::atomic<bool> is_forked_child(false);

// filter_gen is bumped by set_filter(); trace_limit_gen records the generation that hit its limit
static std::atomic<uint64_t> filter_gen(0);
static std::atomic<uint64_t> trace_limit_gen(0);
static void (*trace_limit_handler)() = nullptr;

// see dev_notes.txt "fork() handling"
static void atfork_prepare_handler()
{
    BatchedLogManager::prepare_queue_for_fork();
    fflush(stdout);
    fflush(stderr);
}

static void atfork_parent_handler()
{
    BatchedLogManager::queue_unlock_after_fork();
}

static void atfork_child_handler()
{
    is_forked_child.store(true);
    BatchedLogManager::handle_forked_child();
}

void BatchedLogManager::handle_forked_child()
{
    running.store(false);
    // the parent's writer thread doesn't exist here; join()/detach() would fail
    // coverity[leaked_storage]
    static_cast<void>(writer_thread.release());

    queue.reinit_for_fork();

    // the parent still holds and will emit these bytes
    buffer.discard();

    // counts for threads that don't exist in the child
    pending_buffers.store(0, std::memory_order_relaxed);
}

static struct ForkHandlerRegistrar {
    ForkHandlerRegistrar() {
        pthread_atfork(atfork_prepare_handler, atfork_parent_handler, atfork_child_handler);
    }
} fork_handler_registrar;

class BatchedLoggerPeriodicFlush : public snort::AnalyzerCommand
{
public:
    BatchedLoggerPeriodicFlush(ControlConn* ctrl = nullptr)
        : AnalyzerCommand(ctrl) {}

    bool execute(Analyzer&) override
    {
        BatchedLogManager::flush_thread_buffers();
        return true;
    }

    const char* stringify() override { return "BATCHED_LOGGER_PERIODIC_FLUSH"; }
};

void LogBuffer::append(FILE* out_fh, bool out_use_syslog, const char* msg, size_t len, LogType log_type)
{
    // empty-append would leave pending_buffers inc'd with no matching dec
    if (len == 0)
        return;
    // other streams may be closed before the batch is written; see dev_notes.txt
    assert(out_use_syslog or !out_fh or out_fh == stdout or out_fh == stderr);
    // decided here: the writer thread can't see this thread's quiet-bypass flag
    if (out_fh == stdout and (log_type & LOG_TYPE_QUIET_SUPPRESSIBLE)
        and snort::SnortConfig::log_quiet())
        return;

    // a batch has one destination, and the tracer filter must not see other content
    if (size > 0 and (out_fh != fh or out_use_syslog != use_syslog
        or ((log_type ^ log_types) & PACKET_TRACER)))
        flush();

    if (len >= LOG_BUFFER_THRESHOLD)
    {
        flush();
        LogBatch batch;
        batch.data.assign(msg, msg + len);
        batch.size = len;
        batch.fh = out_fh;
        batch.use_syslog = out_use_syslog;
        batch.log_types = log_type;
        BatchedLogManager::push_batch(std::move(batch));
        return;
    }

    if (len >= LOG_BUFFER_THRESHOLD - size)
        flush();
    // syslog content is flushed before returning, so it is never pending
    if (size == 0 and !out_use_syslog)
    {
        BatchedLogManager::pending_buffers.fetch_add(1, std::memory_order_release);
        counted = true;
    }
    std::memcpy(buffer + size, msg, len);
    size += len;
    this->fh = out_fh;
    this->use_syslog = out_use_syslog;
    this->log_types |= log_type;

    // one syslog() record per log() call
    if (out_use_syslog)
        flush();
}

void LogBuffer::flush()
{
    if (size == 0)
        return;

    LogBatch batch;
    batch.data.assign(buffer, buffer + size);
    batch.size = size;
    batch.fh = fh;
    batch.use_syslog = use_syslog;
    batch.is_control_message = false;
    batch.log_types = log_types;
    BatchedLogManager::push_batch(std::move(batch));
    size = 0;
    log_types = LOG_TYPE_NONE;
    last_flush_time = std::chrono::steady_clock::now();
    if (counted)
    {
        BatchedLogManager::pending_buffers.fetch_sub(1, std::memory_order_release);
        counted = false;
    }
}

void LogBuffer::discard()
{
    if (size == 0)
        return;
    size = 0;
    log_types = LOG_TYPE_NONE;
    if (counted)
    {
        BatchedLogManager::pending_buffers.fetch_sub(1, std::memory_order_release);
        counted = false;
    }
}

LogBuffer::~LogBuffer()
{
    if (size > 0 and counted)
        BatchedLogManager::pending_buffers.fetch_sub(1, std::memory_order_release);
}

void LogBuffer::send_control_message(const char* msg, size_t len, uint64_t gen)
{
    // control messages bypass pending_buffers — they go straight to the queue
    if (len > LOG_BUFFER_THRESHOLD)
        return;

    LogBatch batch;
    batch.data.assign(msg, msg + len);
    batch.size = len;
    batch.fh = nullptr;
    batch.use_syslog = false;
    batch.is_control_message = true;
    batch.filter_gen = gen;
    BatchedLogManager::push_batch(std::move(batch));
}

QueueSync::QueueSync()
{
    pthread_mutex_init(&mtx, nullptr);
    pthread_cond_init(&cv, nullptr);
    pthread_cond_init(&idle_cv, nullptr);
}

BatchQueue::BatchQueue() : buffer(LOG_QUEUE_SIZE), sync(std::make_unique<QueueSync>())
{ }

uint64_t BatchQueue::push(LogBatch&& batch)
{
    pthread_mutex_lock(&sync->mtx);
    size_t next_tail = tail + 1;

    if (next_tail >= LOG_QUEUE_SIZE)
        next_tail = 0;
    if (next_tail == head)
    {
        head++;
        if (head >= LOG_QUEUE_SIZE)
            head = 0;
        overwrite_count++;
    }

    uint64_t seq = ++pushed_seq;
    batch.seq = seq;
    buffer[tail] = std::move(batch);
    tail = next_tail;
    pthread_cond_signal(&sync->cv);
    pthread_mutex_unlock(&sync->mtx);
    return seq;
}

bool BatchQueue::pop(LogBatch& batch)
{
    pthread_mutex_lock(&sync->mtx);

    if (head == tail)
    {
        pthread_mutex_unlock(&sync->mtx);
        return false;
    }

    batch = std::move(buffer[head]);
    // drop moved-from slot's residual capacity so ring footprint stays bounded
    buffer[head] = LogBatch();
    head++;
    if (head >= LOG_QUEUE_SIZE)
        head = 0;

    processing = true;
    current_seq = batch.seq;
    pthread_mutex_unlock(&sync->mtx);
    return true;
}

void BatchQueue::mark_processing_done()
{
    pthread_mutex_lock(&sync->mtx);
    processing = false;
    done_seq = current_seq;
    pthread_cond_broadcast(&sync->idle_cv);
    pthread_mutex_unlock(&sync->mtx);
}

void BatchQueue::wait()
{
    pthread_mutex_lock(&sync->mtx);
    while (head == tail)
        pthread_cond_wait(&sync->cv, &sync->mtx);
    pthread_mutex_unlock(&sync->mtx);
}

bool BatchQueue::empty() const
{
    pthread_mutex_lock(&sync->mtx);
    bool is_empty = (head == tail);
    pthread_mutex_unlock(&sync->mtx);
    return is_empty;
}

void BatchQueue::wait_until_idle()
{
    pthread_mutex_lock(&sync->mtx);
    while ((head != tail) || processing)
        pthread_cond_wait(&sync->idle_cv, &sync->mtx);
    pthread_mutex_unlock(&sync->mtx);
}

uint64_t BatchQueue::last_pushed() const
{
    pthread_mutex_lock(&sync->mtx);
    uint64_t seq = pushed_seq;
    pthread_mutex_unlock(&sync->mtx);
    return seq;
}

void BatchQueue::wait_for(uint64_t seq)
{
    // FIFO with one writer: done_seq passes an overwritten batch once a later one is written
    pthread_mutex_lock(&sync->mtx);
    while (done_seq < seq)
        pthread_cond_wait(&sync->idle_cv, &sync->mtx);
    pthread_mutex_unlock(&sync->mtx);
}

// see dev_notes.txt "fork() handling"
void BatchQueue::prepare_for_fork()
{
    spare = std::make_unique<QueueSync>();
    pthread_mutex_lock(&sync->mtx);
    while (processing)
        pthread_cond_wait(&sync->idle_cv, &sync->mtx);
}

void BatchQueue::parent_after_fork()
{
    pthread_mutex_unlock(&sync->mtx);
    spare.reset();
}

void BatchQueue::reinit_for_fork()
{
    // kept, not freed: its mutex is still locked by the prepare handler
    spare->inherited = std::move(sync);
    sync = std::move(spare);

    // single-threaded child; nothing else can observe these yet
    // coverity[missing_lock]
    processing = false;
    // coverity[missing_lock]
    head = 0;
    // coverity[missing_lock]
    tail = 0;
    // coverity[missing_lock]
    pushed_seq = current_seq = done_seq = 0;
}

struct FilterData
{
    std::string filter;
    pcre2_code* re = nullptr;
    pcre2_match_data* match_data = nullptr;
    bool stop_trace = false;
    int max_matches = 1;
    uint64_t revision = 0;
    uint64_t gen = 0;

    void clear()
    {
        if (match_data) pcre2_match_data_free(match_data);
        if (re) pcre2_code_free(re);
        filter.clear();
        match_data = nullptr;
        re = nullptr;
        stop_trace = false;
        max_matches = 1;
        revision++;
    }
};


static FilterData s_filter;

static void update_filter(const std::string& pattern_s, uint64_t gen)
{
    s_filter.clear();
    s_filter.gen = gen;
    if (pattern_s.empty())
        return;

    std::string pattern;
    if (pattern_s[0] == 'Y')
    {
        s_filter.stop_trace = true;

        // Parse format: "Y:<count>:<regex>" or "Y<regex>" (legacy)
        size_t first_colon = pattern_s.find(':', 1);
        if (first_colon != std::string::npos)
        {
            size_t second_colon = pattern_s.find(':', first_colon + 1);
            if (second_colon != std::string::npos)
            {
                std::string count_str = pattern_s.substr(first_colon + 1, second_colon - first_colon - 1);

                // Parse match count defensively (control-plane input); default to 1 on any error.
                 char* end = nullptr;
                 long parsed = std::strtol(count_str.c_str(), &end, 10);
                 if (end == count_str.c_str() || *end != '\0' || parsed < 1)
                     s_filter.max_matches = 1;
                 else if (parsed > 20) // max match limit to 20
                     s_filter.max_matches = 20;
                 else
                     s_filter.max_matches = static_cast<int>(parsed);

                pattern = pattern_s.substr(second_colon + 1);
            }
            else
            {
                // Old format "Y<regex>" - default to 1 match
                s_filter.max_matches = 1;
                pattern = pattern_s.substr(1);
            }
        }
        else
        {
            // Old format "Y<regex>" - default to 1 match
            s_filter.max_matches = 1;
            pattern = pattern_s.substr(1);
        }
    }
    else
    {
        s_filter.stop_trace = false;
        s_filter.max_matches = 1;
        pattern = pattern_s.substr(1);
    }

    int error_code;
    PCRE2_SIZE error_offset;

    pcre2_code* re = pcre2_compile((PCRE2_SPTR)pattern.c_str(), PCRE2_ZERO_TERMINATED,
        PCRE2_MULTILINE, &error_code, &error_offset, nullptr);

    if (!re)
        return;

    pcre2_match_data* match_data = pcre2_match_data_create_from_pattern(re, nullptr);
    if (!match_data)
    {
        pcre2_code_free(re);
        return;
    }

    s_filter.filter = std::move(pattern);
    s_filter.re = re;
    s_filter.match_data = match_data;
}

void BatchedLogManager::set_filter(const std::string& pattern)
{
    LogBuffer::send_control_message(pattern.c_str(), pattern.size(), ++filter_gen);
}

void BatchedLogManager::shutdown()
{
    // checked before !running, which is always false in a not-yet-restarted child
    if (is_forked_child.load())
    {
        running = false;
        if (!s_filter.filter.empty())
            s_filter.clear();
        return;
    }

    if (!running)
        return;

    stop_periodic_flush();
    flush_thread_buffers();

    running = false;
    queue.push({});

    if (writer_thread && writer_thread->joinable())
        writer_thread->join();
    writer_thread.reset();

    // the writer is the only other user of s_filter
    if (!s_filter.filter.empty())
        s_filter.clear();

    if (BatchQueue::get_overwrite_count() > 0)
        fprintf(stderr, "BatchedLogManager Stats: Ring buffer overwrites = %lu\n",
            static_cast<unsigned long>(BatchQueue::get_overwrite_count()));
}

// Only main and packet threads are reached by the periodic flush.
static bool reached_by_periodic_flush()
{ return snort::is_packet_thread() or snort::in_main_thread(); }

void BatchedLogManager::log(FILE* fh, bool use_syslog, const char* msg, size_t len, LogType log_type)
{
    buffer.append(fh, use_syslog, msg, len, log_type);
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - buffer.last_flush_time);

    if (elapsed >= LOG_TIME_THRESHOLD or !reached_by_periodic_flush())
        buffer.flush();

#ifdef REG_TEST
    // deterministic ordering for output-diffing tests
    flush_and_wait();
#endif
}

void BatchedLogManager::log(FILE* fh, bool use_syslog, const char* format, va_list& ap, LogType log_type)
{
    thread_local char temp[LOG_BYTE_LIMIT];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int len = vsnprintf(temp, sizeof(temp), format, ap_copy);
    va_end(ap_copy);

    if (len < 0)
        len = 0;

    if (len >= LOG_BYTE_LIMIT)
    {
        std::vector<char> big(len + 1);
        va_copy(ap_copy, ap);
        vsnprintf(big.data(), big.size(), format, ap_copy);
        va_end(ap_copy);
        buffer.append(fh, use_syslog, big.data(), len, log_type);
    }
    else
        buffer.append(fh, use_syslog, temp, len, log_type);

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - buffer.last_flush_time);

    if (elapsed >= LOG_TIME_THRESHOLD or !reached_by_periodic_flush())
        buffer.flush();

#ifdef REG_TEST
    flush_and_wait();
#endif
}

static void s_batched_logger_flush_handler(void*)
{
    BatchedLogManager::flush_thread_buffers();
    BatchedLogManager::apply_pending_trace_limit();

    // warn once, directly: queueing it could drop it in the same overflow
    static std::atomic<bool> overwrite_warned(false);
    if (BatchQueue::get_overwrite_count() > 0 and !overwrite_warned.exchange(true))
    {
        static const char msg[] = "BatchedLogManager: log queue overflowed; oldest entries were dropped\n";
        if (snort::SnortConfig::log_syslog())
            syslog(LOG_DAEMON | LOG_WARNING, "%s", msg);
        else
            fputs(msg, stderr);
    }

    // see dev_notes.txt "periodic flush"
    static bool pending_last_tick = false;
    bool pending_now = BatchedLogManager::has_pending_buffers();
    bool stuck = pending_now and pending_last_tick;
    pending_last_tick = pending_now;

    if (!stuck)
        return;
    main_broadcast_command(new BatchedLoggerPeriodicFlush());
}

void BatchedLogManager::start_periodic_flush()
{
    Periodic::register_handler(s_batched_logger_flush_handler, nullptr, 0, 250);
}

void BatchedLogManager::stop_periodic_flush()
{
    Periodic::unregister_handler(s_batched_logger_flush_handler);
}

void BatchedLogManager::flush_thread_buffers()
{
    buffer.flush();
}

void BatchedLogManager::flush_and_wait()
{
    buffer.flush();
    // everything queued before this call, from any thread, but nothing after
    if (running and !is_forked_child.load())
        queue.wait_for(queue.last_pushed());
}

void BatchedLogManager::set_trace_limit_handler(void (*handler)())
{
    trace_limit_handler = handler;
}

void BatchedLogManager::apply_pending_trace_limit()
{
    uint64_t gen = trace_limit_gen.exchange(0);
    if (gen and gen == filter_gen.load() and trace_limit_handler)
        trace_limit_handler();
}

void BatchedLogManager::push_batch(LogBatch&& batch)
{
    if (is_forked_child.load())
    {
        // single-threaded child before restart_after_fork(): no writer, drain inline
        if (batch.is_control_message)
            update_filter(std::string(batch.data.data(), batch.size), batch.filter_gen);
        else
            print_batch(batch);
        return;
    }
    queue.push(std::move(batch));
}

void BatchedLogManager::restart_after_fork()
{
    if (running.load() or !is_forked_child.load())
        return;

    is_forked_child.store(false);
    running.store(true);

    snort::ThreadConfig* thread_config = snort::SnortConfig::get_conf()->thread_config;
    thread_config->implement_named_thread_affinity("BatchedLoggerWriter");
    writer_thread = std::make_unique<std::thread>(writer_thread_func);
    SET_THREAD_NAME(writer_thread->native_handle(), "snort3.logger");
    thread_config->implement_thread_affinity(STHREAD_TYPE_MAIN, snort::ThreadConfig::DEFAULT_THREAD_ID);

    sched_param sch_params;
    sch_params.sched_priority = 1;
    pthread_setschedparam(writer_thread->native_handle(), SCHED_OTHER, &sch_params);

    // the periodic handler was inherited through fork(); don't register it twice
}

void BatchedLogManager::print_batch(const LogBatch& batch)
{
    // only the writer (or the single-threaded post-fork child) gets here
    static bool stop_trace = false;
    static uint64_t revision = 0;
    static int match_count = 0;

    // reset condition if filter was changed by user
    if (s_filter.revision != revision)
    {
        revision = s_filter.revision;
        stop_trace = false;
        match_count = 0;
    }

    // the match limit only stops tracer output
    bool is_tracer_batch = (batch.log_types & PACKET_TRACER) != 0;
    if (stop_trace and is_tracer_batch)
        return;

    // Only apply filters to PacketTracer content
    if (!s_filter.filter.empty() && is_tracer_batch)
    {
        int rc = pcre2_match(
            s_filter.re, reinterpret_cast<PCRE2_SPTR>(batch.data.data()),
            batch.size, 0, 0, s_filter.match_data, nullptr);

        if (rc < 0)
            return; // Skip printing if no match

        if (s_filter.stop_trace)
        {
            match_count++;
            if (match_count >= s_filter.max_matches)
            {
                stop_trace = true;
                trace_limit_gen.store(s_filter.gen);
            }
        }

        revision = s_filter.revision;
    }

    if (!batch.use_syslog and batch.fh)
    {
        fprintf(batch.fh, "%.*s", static_cast<int>(batch.size), batch.data.data());
        // a mid-line flush lets PTY readers (pexpect) race ahead of the line
        if (batch.size > 0 and batch.data[batch.size - 1] == '\n')
            fflush(batch.fh);
    }
    else
    {
        // one syslog record per batch keeps multi-line messages together
        if (batch.size > 0)
        {
            size_t msg_len = batch.size;
            while (msg_len > 0 and batch.data[msg_len - 1] == '\n')
                --msg_len;

            if (msg_len > 0)
            {
                int priority = LOG_NOTICE;
                int facility = LOG_DAEMON;
                if (batch.log_types & (FATAL_ERROR | ERROR_MESSAGE))
                {
                    priority = LOG_ERR;
                    facility = LOG_CONS | LOG_DAEMON;
                }
                else if (batch.log_types & WARNING_MESSAGE)
                {
                    priority = LOG_WARNING;
                }
                syslog(facility | priority, "%.*s", static_cast<int>(msg_len), batch.data.data());
            }
        }
    }
}

void BatchedLogManager::writer_thread_func()
{
    while (running or !queue.empty())
    {
        LogBatch batch;

        if (queue.pop(batch))
        {
            if (batch.is_control_message)
                update_filter(std::string(batch.data.data(), batch.size), batch.filter_gen);
            else
                print_batch(batch);

            queue.mark_processing_done();
        }
        else
            queue.wait();
    }
}

void BatchedLogManager::init()
{
    if (running)
        return;

    // daemonize() skips restart_after_fork() when buffering was off at fork time
    is_forked_child.store(false);

    running = true;

    snort::ThreadConfig* thread_config = snort::SnortConfig::get_conf()->thread_config;
    thread_config->implement_named_thread_affinity("BatchedLoggerWriter");
    writer_thread = std::make_unique<std::thread>(writer_thread_func);
    SET_THREAD_NAME(writer_thread->native_handle(), "snort3.logger");
    thread_config->implement_thread_affinity(STHREAD_TYPE_MAIN, snort::ThreadConfig::DEFAULT_THREAD_ID);

    static std::once_flag atexit_flag;
    std::call_once(atexit_flag, []() { std::atexit(BatchedLogManager::shutdown); });

    sched_param sch_params;
    sch_params.sched_priority = 1;
    pthread_setschedparam(writer_thread->native_handle(), SCHED_OTHER, &sch_params);

    start_periodic_flush();
}

} // namespace BatchedLogger
