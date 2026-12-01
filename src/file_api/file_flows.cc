//--------------------------------------------------------------------------
// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.
// Copyright (C) 2012-2013 Sourcefire, Inc.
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
/*
 ** Author(s):  Hui Cao <huica@cisco.com>
 **
 ** NOTES
 ** 8.15.15 - Initial Source Code. Hui Cao
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "file_flows.h"

#include <cinttypes>
#include "detection/detection_engine.h"
#include "flow/flow.h"
#include "log/messages.h"
#include "main/snort_config.h"
#include "main/thread.h"
#include "managers/inspector_manager.h"
#include "packet_io/packet_tracer.h"
#include "protocols/packet.h"
#include "trace/trace_api.h"

#include "file_cache.h"
#include "file_config.h"
#include "file_lib.h"
#include "file_module.h"
#include "file_service.h"
#include "file_stats.h"
#include <thread>

#ifdef UNIT_TEST
#include "catch/snort_catch.h"
#endif

using namespace snort;

unsigned FileFlows::file_flow_data_id = 0;
static THREAD_LOCAL uint32_t max_file_id = 0;

namespace snort
{
    FilePosition get_file_position(Packet* pkt)
    {
        FilePosition position = SNORT_FILE_POSITION_UNKNOWN;
        Packet* p = static_cast<Packet*>(pkt);

        if (p->is_full_pdu())
            position = SNORT_FILE_FULL;
        else if (p->is_pdu_start())
            position = SNORT_FILE_START;
        else if (p->packet_flags & PKT_PDU_TAIL)
            position = SNORT_FILE_END;
        else if (get_file_processed_size(p->flow))
            position = SNORT_FILE_MIDDLE;

        return position;
    }
}

static void populate_trace_data(FileContext* context)
{
    std::stringstream ss;
    context->print_file_name(ss);
    std::string file_name = ss.str();

    PacketTracer::daq_log("file+%" PRId64"+Matched policy id %u, identification %s, signature %s, capture %s+"
                "File with ID %" PRIu64 ", name %s, type %s, size %" PRIu64 ", SHA %s detected. Verdict %s.$",
                PacketTracer::get_time(),
                context->get_policy_id(),
                ((context->is_file_type_enabled() || context->get_file_type() || context->get_file_sig_sha256()) ? "<on>" : "<off>"),
                ((context->is_file_signature_enabled() || context->get_file_sig_sha256()) ? "<on>" : "<off>"),
                (context->is_file_capture_enabled() ? "<on>" : "<off>"),
                context->get_file_id(),
                (file_name.empty() ? "<empty>" : file_name.c_str()),
                file_type_name(context->get_file_type()).c_str(),
                context->get_file_size(),
                (context->get_file_sig_sha256() ? context->sha_to_string(context->get_file_sig_sha256()).c_str(): "<empty>"),
                VerdictName[context->verdict].c_str());
}

void FileFlows::handle_retransmit(Packet* p)
{
    FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, p,
        "handle_retransmit:queried for verdict\n");
    if (file_policy == nullptr)
        return;

    bool is_new_context = false;
    FileContext* file = get_file_context(pending_file_id, false, is_new_context);
    if ((file == nullptr) or
        ((file->verdict != FILE_VERDICT_PENDING) and (file->is_cacheable())
            and !pending_resolution))
    {
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL, p,
            "handle_retransmit:context is null or verdict not pending, returning\n");
        return;
    }

    FileCache* file_cache = FileService::get_file_cache();

    if (file_cache)
    {
        set_current_file_context(file);

        FileVerdict verdict = file_cache->resume_pending_verdict(p, file, file_policy);
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, p,
            "handle_retransmit:file cache verdict %d\n", verdict);
        if (verdict != FILE_VERDICT_PENDING and verdict != FILE_VERDICT_UNKNOWN)
            pending_resolution = false;
    }
    else
    {
        file_policy->signature_lookup(p, file);
        file->log_file_event(flow, file_policy);
        if (file->verdict != FILE_VERDICT_PENDING and file->verdict != FILE_VERDICT_UNKNOWN)
            pending_resolution = false;
    }
}

FileFlows* FileFlows::get_file_flows(Flow* flow, bool to_create)
{
    FileFlows* fd = static_cast<FileFlows*>(flow->get_flow_data(FileFlows::file_flow_data_id));

    if (!to_create or fd)
        return fd;

    if (FileService::is_file_service_enabled())
    {
        fd = new FileFlows(flow);
        flow->set_flow_data(fd);
        fd->set_file_policy(get_network_policy()->get_base_file_policy());
    }

    return fd;
}

// cppcheck-suppress constParameterPointer ; exported API retains mutable Flow pointer
FilePolicyBase* FileFlows::get_file_policy(Flow* flow)
{
    FileFlows* fd = static_cast<FileFlows*>(flow->get_flow_data(FileFlows::file_flow_data_id));

    if (fd)
        return fd->get_file_policy();

    return nullptr;
}

void FileFlows::set_current_file_context(FileContext* ctx)
{
    // Free the previous file's deferred context. Skip if the caller is
    // installing it back as current -- freeing would dangle current_context.
    if (deferred_delete_context and (deferred_delete_context != ctx))
        retire_victim(deferred_delete_context);

    current_context = ctx;
    // Explicit install overrides any file_id-based lookup.
    current_file_id = 0;
}

FileFlows::CurrentContextSlot
FileFlows::swap_current_file_context_no_delete(FileContext* new_ctx)
{
    CurrentContextSlot saved { current_context, current_file_id };
    current_context = new_ctx;
    current_file_id = 0;
    return saved;
}

void
FileFlows::restore_current_file_context_no_delete(const CurrentContextSlot& saved)
{
    current_context = saved.ctx;
    current_file_id = saved.id;
}

// Contexts in main_context, partially_processed_contexts and the deferred slot
// are owned by this flow: charged when adopted, released when deleted
static void charge_context(Flow* flow)
{
    if (flow)
        flow->add_mem(sizeof(FileContext));
}

static void release_context(Flow* flow)
{
    if (flow)
        flow->sub_mem(sizeof(FileContext));
}

bool FileFlows::is_file_processing_complete() const
{ return main_context and main_context->processing_complete; }

FileContext* FileFlows::get_current_file_context()
{
    if (current_file_id)
    {
        bool is_new_context = false;
        return get_file_context(current_file_id, false, is_new_context);
    }
    return current_context;
}

uint64_t FileFlows::get_new_file_instance()
{
    uint64_t thread_id = get_instance_id();
    return ((thread_id << 32) | max_file_id++);
}

FileFlows::~FileFlows()
{
    // Ownership: main_context, partially_processed_contexts entries, and
    // deferred_delete_context are owning slots (mutually disjoint at
    // observable points). current_context and current_file_id are aliases.
    // Drop aliases before walking owners so retire_victim() does no work
    // re-nulling them for each owning slot.
    current_context = nullptr;
    current_file_id = 0;

    // Route owning slots through retire_victim() to keep the single
    // free-and-null protocol used by the setter and remove paths.
    FileContext* dc = deferred_delete_context;
    deferred_delete_context = nullptr;
    retire_victim(dc);

    FileContext* mc = main_context;
    main_context = nullptr;
    retire_victim(mc);

    // Move-out before the loop so retire_victim() never sees a
    // partially-cleared partially_processed_contexts.
    auto ppc = std::move(partially_processed_contexts);
    partially_processed_contexts.clear();
    for (auto const& elem : ppc)
        retire_victim(elem.second);

    FilePolicyBase::delete_file_policy(file_policy);
    file_policy = nullptr;
}

FileContext* FileFlows::find_main_file_context(FilePosition pos, FileDirection dir, size_t index)
{
    /* Attempt to get a previously allocated context. */
    FileContext* context = main_context;

    if (context)
    {
        if ((pos == SNORT_FILE_MIDDLE)or (pos == SNORT_FILE_END))
            return context;
        else
        {
            release_context(flow);
            delete context;
        }
    }

    context = new FileContext;
    charge_context(flow);
    main_context = context;
    context->check_policy(flow, dir, file_policy);

    if (!index)
    {
        context->set_file_id(get_new_file_instance());
        context->set_not_cacheable();
    }
    else
        context->set_file_id(index);

    return context;
}

FileContext* FileFlows::get_partially_processed_context(uint64_t file_id)
{
    auto elem = partially_processed_contexts.find(file_id);
    if (elem != partially_processed_contexts.end())
        return elem->second;
    return nullptr;
}

FileContext* FileFlows::get_file_context(
    uint64_t file_id, bool to_create, bool& is_new_context,
    uint64_t multi_file_processing_id)
{
    is_new_context = false;

    // First check if this file is currently being processed
    if (!multi_file_processing_id)
        multi_file_processing_id = file_id;
    FileContext* context = get_partially_processed_context(multi_file_processing_id);

    // Otherwise check if it has been fully processed and is in the file cache. If the file is not
    // in the cache, don't add it.
    if (!context)
    {
        FileCache* file_cache = FileService::get_file_cache();
        assert(file_cache);
        context = file_cache->get_file(flow, file_id, false, true);
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "get_file_context:trying to get context from cache\n");

        if (context)
        {
            bool cached_pending = false;
            FileContext* private_copy = file_cache->dup_cache_context(flow, file_id, cached_pending);
            if (private_copy)
            {
                context = private_copy;
                is_new_context = false;
                charge_context(flow);
                partially_processed_contexts[multi_file_processing_id] = context;
                context->set_cache_dup();
                context->set_limit_excluded();
                ++cache_dup_count;
                FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
                    "get_file_context:created private copy (pending=%d)\n", cached_pending);
            }
            else
                context = nullptr;
        }
    }

    // If we haven't found the context, create it and store it on the file flows object
    if (!context and to_create)
    {
        const FileConfig* fc = get_file_config(SnortConfig::get_conf());
        const size_t new_context_count =
            partially_processed_contexts.size() - cache_dup_count;
        if (new_context_count == fc->max_files_per_flow)
        {
            FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL, GET_CURRENT_PACKET,
               "max file per flow limit reached %lu\n", partially_processed_contexts.size());
            file_counts.files_over_flow_limit_not_processed++;
            events.create_event(EVENT_FILE_DROPPED_OVER_LIMIT);
        }
        else
        {
            context = new FileContext;
            charge_context(flow);
            is_new_context = true;
            partially_processed_contexts[multi_file_processing_id] = context;
            FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
                "get_file_context:creating new context\n");
            const size_t concurrent_new =
                partially_processed_contexts.size() - cache_dup_count;
            if (concurrent_new > file_counts.max_concurrent_files_per_flow)
                file_counts.max_concurrent_files_per_flow = concurrent_new;
        }
    }

    return context;
}

void FileFlows::retire_victim(FileContext* victim)
{
    if (!victim)
        return;

    if (current_context == victim)
        current_context = nullptr;
    if (deferred_delete_context == victim)
        deferred_delete_context = nullptr;

    release_context(flow);
    delete victim;
}

// Retired context is ALWAYS deferred: file_process callers may dereference
// `context` after this returns (populate_trace_data when tracing is active),
// so a synchronous delete here would be a use-after-free. Drainage happens
// at the next set_current_file_context(other), the next
// remove_processed_file_context() for a different id, or ~FileFlows.
void FileFlows::remove_processed_file_context(uint64_t file_id)
{
    FileContext* context = get_partially_processed_context(file_id);
    partially_processed_contexts.erase(file_id);
    if (context and context->is_limit_excluded() and cache_dup_count > 0)
        --cache_dup_count;
    if (!context)
        return;

    if (deferred_delete_context and deferred_delete_context != context)
        retire_victim(deferred_delete_context);

    deferred_delete_context = context;
}

/* This function is used to process file that is sent in pieces
 *
 * Return:
 *    true: continue processing/log/block this file
 *    false: ignore this file
 */
bool FileFlows::file_process(Packet* p, uint64_t file_id, const uint8_t* file_data,
    int data_size, uint64_t offset, FileDirection dir, uint64_t multi_file_processing_id,
    FilePosition position, const uint8_t* fname, uint32_t name_size,
    const uint8_t* url, uint32_t url_size, const std::string& host_name, const bool is_partial)
{
    int64_t file_depth = FileService::get_max_file_depth();
    bool continue_processing;
    bool cacheable = file_id or offset;
    bool is_new_context = false;

    if (!multi_file_processing_id)
        multi_file_processing_id = file_id;

    if ((file_depth < 0) or (offset > (uint64_t)file_depth))
    {
        FILE_DEBUG(file_trace , DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL, p,
             "file depth less than zero or offset is more than file depth , returning\n");
        return false;
    }

    FileContext* context = get_file_context(file_id, true, is_new_context, multi_file_processing_id);
    if (!context)
    {
        FILE_DEBUG(file_trace , DEFAULT_TRACE_OPTION_ID, TRACE_CRITICAL_LEVEL, p,
            "file_process:context missing, returning \n");
        return false;
    }
    if (context->has_to_re_eval() and context->processing_complete and not is_partial)
    {
        FILE_DEBUG(file_trace , DEFAULT_TRACE_OPTION_ID, TRACE_CRITICAL_LEVEL, p,
            "file_process:reset context for re-evaluation \n");
        context->reset();
    }
    context->set_partial_flag(is_partial);
    context->set_weak_file_name((const char*)fname, name_size);
    context->set_weak_url((const char*)url, url_size);
    context->set_host(host_name.c_str(), host_name.size());

    if (PacketTracer::is_daq_activated())
        PacketTracer::restart_timer();

    if (!cacheable)
        context->set_not_cacheable();

    if(!context->processing_complete)
        set_current_file_context(context);
    else
        current_file_id = file_id;

    // Only increase file count when there are no queued segments
    // This will ensure we only count a file once in case it has
    // processed bytes 0 but many queued segments
    if (!context->get_processed_bytes() and !context->segments_queued())
    {
        context->check_policy(flow, dir, file_policy);
        context->set_file_id(file_id);
    }

    if ((context->is_cacheable() and not is_new_context) or context->is_partial_download()) // If partial header was seen - check file_cache
    {
        FileVerdict verdict = FileService::get_file_cache()->cached_verdict_lookup(p, context,
            file_policy, file_data, data_size);
        if (verdict != FILE_VERDICT_UNKNOWN and verdict != FILE_VERDICT_PENDING)
        {
            file_counts.file_cache_hits++;
            context->processing_complete = true;
            remove_processed_file_context(multi_file_processing_id);
            if (PacketTracer::is_daq_activated())
                populate_trace_data(context);
            return false;
        }
        else if (verdict == FILE_VERDICT_PENDING)
            return true;
    }

    if (context->processing_complete and context->verdict != FILE_VERDICT_UNKNOWN)
    {
        /*A new file session, but policy might be different*/
        context->check_policy(flow, dir, file_policy);

        if ((context->get_file_sig_sha256()) || !context->is_file_signature_enabled())
        {
            /* Just check file type and signature */
            FILE_DEBUG(file_trace , DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, p,
               "calling context processing for position full\n");
            continue_processing = context->process(p, file_data, data_size, SNORT_FILE_FULL,
                    file_policy);
            if (context->processing_complete)
                remove_processed_file_context(multi_file_processing_id);
            if (PacketTracer::is_daq_activated())
                populate_trace_data(context);
            return continue_processing;
        }
    }

    FILE_DEBUG(file_trace , DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, p,
       "calling context process data_size %d, offset %" PRIu64 ", position %d\n",
        data_size, offset, position);
    // the context may be processed from another flow's packets (SMB2 multichannel)
    context->init_segments(flow);
    continue_processing = context->process(p, file_data, data_size, offset, file_policy, position);
    if (context->processing_complete)
        remove_processed_file_context(multi_file_processing_id);
    if (PacketTracer::is_daq_activated())
        populate_trace_data(context);
    return continue_processing;
}

/*
 * Return:
 *    true: continue processing/log/block this file
 *    false: ignore this file
 */
bool FileFlows::file_process(Packet* p, const uint8_t* file_data, int data_size,
    FilePosition position, bool upload, size_t file_index, const uint8_t* fname, uint32_t name_size)
{
    FileContext* context;
    FileDirection direction = upload ? FILE_UPLOAD : FILE_DOWNLOAD;
    /* if both disabled, return immediately*/
    if (!FileService::is_file_service_enabled())
    {
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL, p,
           "file_process:file service not enabled, returning\n");
        return false;
    }

    if (position == SNORT_FILE_POSITION_UNKNOWN)
    {
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL, p,
           "file_process:position of file is unknown, returning\n");
        return false;
    }

    if (PacketTracer::is_daq_activated())
        PacketTracer::restart_timer();

    context = find_main_file_context(position, direction, file_index);
    FileCache* file_cache = FileService::get_file_cache();
    if (file_cache and file_cache->cached_context_not_cacheable(flow, file_index))
        context->set_not_cacheable();

    set_current_file_context(context);
    context->set_weak_file_name((const char*)fname, name_size);

    if (!context->processing_complete)
        context->set_signature_state(gen_signature);
    bool file_process_ret = context->process(p, file_data, data_size, position, file_policy);
    if (PacketTracer::is_daq_activated())
        populate_trace_data(context);
    return file_process_ret;
}

/*
 * Return:
 *    true: continue processing this file
 *    false: ignore this file
 */
bool FileFlows::set_file_name(const uint8_t* fname, uint32_t name_size, uint64_t file_id,
    uint64_t multi_file_processing_id, const uint8_t* url, uint32_t url_size)
{
    FileContext* context;
    if (file_id)
    {
        bool is_new_context = false;
        context = get_file_context(file_id, false, is_new_context, multi_file_processing_id);
    }
    else
        context = get_current_file_context();
    if ( !context )
        return false;

    if ( !context->is_url_set() )
        context->set_url((const char*)url, url_size);

    if ( !context->is_file_name_set() )
    {
        context->set_file_name((const char*)fname, name_size);
        context->log_file_event(flow, file_policy);
    }

    if ((context->get_processed_bytes() == (uint64_t)FileService::get_max_file_depth()) or
        ((context->get_file_type() != SNORT_FILE_TYPE_CONTINUE) and
            (!context->is_file_capture_enabled()) and (!context->is_file_signature_enabled())))
    {
        context->processing_complete = true;
        // this can be called by inspector also if needed instead of here based on return value
        remove_processed_file_context(multi_file_processing_id);
        return false;
    }
    return true;
}

// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
void FileFlows::add_pending_file(uint64_t file_id)
{
    current_file_id = pending_file_id = file_id;
    pending_resolution = true;
}
//--------------------------------------------------------------------------
// unit tests
//--------------------------------------------------------------------------

#ifdef UNIT_TEST

namespace snort
{
// Mirrors the FI_TEST pattern in file_lib.cc.
class FF_TEST_CONTEXT : public FileContext
{
public:
    explicit FF_TEST_CONTEXT(uint64_t id) { set_file_id(id); }
};

struct FFTestAccessor
{
    static auto& ppc(FileFlows& ff) { return ff.partially_processed_contexts; }
    static FileContext*& current_context(FileFlows& ff) { return ff.current_context; }
    static uint64_t& current_file_id(FileFlows& ff) { return ff.current_file_id; }
    static FileContext*& deferred(FileFlows& ff) { return ff.deferred_delete_context; }
    static FileContext*& main_context(FileFlows& ff) { return ff.main_context; }
    static FileContext* find_main(FileFlows& ff, FilePosition pos)
    { return ff.find_main_file_context(pos, FILE_DOWNLOAD); }
};
} // namespace snort

TEST_CASE ("retire defers delete, dtor drains it", "[file_flows][lifecycle]")
{
    // cppcheck-suppress unreadVariable
    auto* ff = new FileFlows(nullptr);
    auto* a  = new FF_TEST_CONTEXT(1);
    FFTestAccessor::ppc(*ff)[1] = a;

    ff->remove_processed_file_context(1);
    CHECK(FFTestAccessor::deferred(*ff) == a);
    CHECK(FFTestAccessor::ppc(*ff).empty());

    delete ff;
}

TEST_CASE ("retire then set drops deferred via retire_victim",
           "[file_flows][lifecycle]")
{
    // cppcheck-suppress unreadVariable
    auto* ff = new FileFlows(nullptr);
    auto* a  = new FF_TEST_CONTEXT(1);
    auto* b  = new FF_TEST_CONTEXT(2);

    FFTestAccessor::ppc(*ff)[1] = a;
    FFTestAccessor::current_context(*ff) = a;

    ff->remove_processed_file_context(1);
    CHECK(FFTestAccessor::deferred(*ff) == a);

    ff->set_current_file_context(b);
    CHECK(FFTestAccessor::deferred(*ff) == nullptr);
    CHECK(FFTestAccessor::current_context(*ff) == b);

    delete b;
    FFTestAccessor::current_context(*ff) = nullptr;
    delete ff;
}

TEST_CASE ("CSCwt96192 regression: retire non-current then set other",
           "[file_flows][lifecycle]")
{
    // cppcheck-suppress unreadVariable
    auto* ff = new FileFlows(nullptr);
    auto* a  = new FF_TEST_CONTEXT(1);
    auto* b  = new FF_TEST_CONTEXT(2);
    auto* c  = new FF_TEST_CONTEXT(3);

    FFTestAccessor::ppc(*ff)[1] = a;
    FFTestAccessor::ppc(*ff)[2] = b;
    FFTestAccessor::current_context(*ff) = a;

    ff->remove_processed_file_context(2);
    CHECK(FFTestAccessor::deferred(*ff) == b);
    CHECK(FFTestAccessor::ppc(*ff).count(1) == 1);

    ff->set_current_file_context(c);
    CHECK(FFTestAccessor::deferred(*ff) == nullptr);
    CHECK(FFTestAccessor::current_context(*ff) == c);
    CHECK(FFTestAccessor::ppc(*ff).count(1) == 1);

    delete c;
    FFTestAccessor::current_context(*ff) = nullptr;
    delete ff;
}

TEST_CASE ("ISS-1 regression: caller deref after remove is safe",
           "[file_flows][lifecycle]")
{
    // cppcheck-suppress unreadVariable
    auto* ff = new FileFlows(nullptr);
    auto* x  = new FF_TEST_CONTEXT(42);
    FFTestAccessor::ppc(*ff)[42] = x;

    ff->remove_processed_file_context(42);
    CHECK(x->get_file_id() == 42);

    delete ff;
}

TEST_CASE ("nested retire drains prior via retire_victim",
           "[file_flows][lifecycle]")
{
    // cppcheck-suppress unreadVariable
    auto* ff = new FileFlows(nullptr);
    auto* a  = new FF_TEST_CONTEXT(1);
    auto* b  = new FF_TEST_CONTEXT(2);

    FFTestAccessor::ppc(*ff)[1] = a;
    FFTestAccessor::ppc(*ff)[2] = b;

    ff->remove_processed_file_context(1);
    CHECK(FFTestAccessor::deferred(*ff) == a);

    ff->remove_processed_file_context(2);
    CHECK(FFTestAccessor::deferred(*ff) == b);
    CHECK(FFTestAccessor::ppc(*ff).empty());

    delete ff;
}

TEST_CASE ("dtor drains main + partially_processed_contexts + deferred (original crash shape)",
           "[file_flows][lifecycle]")
{
    auto* ff = new FileFlows(nullptr);
    auto* m  = new FF_TEST_CONTEXT(10);
    auto* a  = new FF_TEST_CONTEXT(1);
    auto* b  = new FF_TEST_CONTEXT(2);

    FFTestAccessor::main_context(*ff) = m;
    FFTestAccessor::ppc(*ff)[1] = a;
    FFTestAccessor::ppc(*ff)[2] = b;
    FFTestAccessor::current_context(*ff) = a;

    // Mimic remove_processed_file_context's erase-then-park sequence.
    FFTestAccessor::ppc(*ff).erase(1);
    FFTestAccessor::deferred(*ff) = a;

    delete ff;
}

TEST_CASE ("swap/restore preserves both current_context and current_file_id",
           "[file_flows][swap]")
{
    auto* ff   = new FileFlows(nullptr);
    auto* prev = new FF_TEST_CONTEXT(7);
    auto* temp = new FF_TEST_CONTEXT(99);

    FFTestAccessor::current_context(*ff) = prev;
    FFTestAccessor::current_file_id(*ff) = 77;

    auto saved = ff->swap_current_file_context_no_delete(temp);

    CHECK(saved.ctx == prev);
    CHECK(saved.id  == 77);
    CHECK(FFTestAccessor::current_context(*ff) == temp);
    CHECK(FFTestAccessor::current_file_id(*ff) == 0);

    ff->restore_current_file_context_no_delete(saved);

    CHECK(FFTestAccessor::current_context(*ff) == prev);
    CHECK(FFTestAccessor::current_file_id(*ff) == 77);

    delete prev;
    delete temp;
    FFTestAccessor::current_context(*ff) = nullptr;
    delete ff;
}

TEST_CASE ("swap/restore does not engage deferred-delete",
           "[file_flows][swap]")
{
    auto* ff    = new FileFlows(nullptr);
    auto* armed = new FF_TEST_CONTEXT(1);
    auto* temp  = new FF_TEST_CONTEXT(2);

    FFTestAccessor::deferred(*ff) = armed;

    auto saved = ff->swap_current_file_context_no_delete(temp);
    CHECK(FFTestAccessor::deferred(*ff) == armed);   // unchanged

    ff->restore_current_file_context_no_delete(saved);
    CHECK(FFTestAccessor::deferred(*ff) == armed);   // unchanged

    delete temp;
    // dtor will drain `armed` via the deferred slot.
    delete ff;
}

TEST_CASE ("flow-owned contexts are charged to the flow", "[file_flows][mem]")
{
    Flow flow;
    const size_t baseline = flow.get_mem_usage();

    auto* ff = new FileFlows(&flow);
    auto* policy = new FilePolicyBase;
    ff->set_file_policy(policy);

    FFTestAccessor::find_main(*ff, SNORT_FILE_START);
    CHECK(flow.get_mem_usage() == baseline + sizeof(FileContext));

    // a new file start replaces the main context
    FFTestAccessor::find_main(*ff, SNORT_FILE_START);
    CHECK(flow.get_mem_usage() == baseline + sizeof(FileContext));

    delete ff;
    CHECK(flow.get_mem_usage() == baseline);
    FilePolicyBase::delete_file_policy(policy);
}

#endif // UNIT_TEST
