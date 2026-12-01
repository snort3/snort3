//--------------------------------------------------------------------------
// Copyright (C) 2015-2026 Cisco and/or its affiliates. All rights reserved.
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

// author Hui Cao <huica@cisco.com>

#ifndef FILE_FLOWS_H
#define FILE_FLOWS_H

// This provides a wrapper to manage several file contexts

#include "flow/flow.h"
#include "helpers/event_gen.h"
#include "main/snort_types.h"

#include "file_api.h"

#include <map>
#include <unordered_map>

static const uint32_t FILE_ID_GID = 150;

enum FileSid
{
    EVENT__NONE = -1,
    EVENT_FILE_DROPPED_OVER_LIMIT = 1,
    EVENT__MAX_VALUE
};

using FileEventGen = EventGen<EVENT__MAX_VALUE, EVENT__NONE, FILE_ID_GID>;

class FileInspect;

namespace snort
{
class FileContext;
class Flow;

class SO_PUBLIC FileFlows : public FlowData
{
public:

    FileFlows(Flow* f) : FlowData(file_flow_data_id), flow(f) { }
    ~FileFlows() override;

    FLOW_DATA_SIZE_OF(FileFlows)
    std::mutex file_flow_context_mutex;
    static void init()
    { file_flow_data_id = FlowData::create_flow_data_id(); }

    void handle_retransmit(Packet*) override;

    // Factory method to get file flows
    static FileFlows* get_file_flows(Flow*, bool to_create=true);
    static FilePolicyBase* get_file_policy(Flow*);

    FileContext* get_current_file_context();

    void set_current_file_context(FileContext*);

    // The active context is the pair (current_context, current_file_id);
    // see get_current_file_context(). Save/restore must round-trip both.
    struct CurrentContextSlot
    {
        FileContext* ctx = nullptr;
        uint64_t     id  = 0;
    };

    // Like set_current_file_context() but does NOT free the previous context;
    // returns a snapshot to pass to restore_current_file_context_no_delete().
    CurrentContextSlot swap_current_file_context_no_delete(FileContext* new_ctx);
    void restore_current_file_context_no_delete(const CurrentContextSlot& saved);

    // Get file context based on file id, create it if does not exist
    FileContext* get_file_context(uint64_t file_id, bool to_create,
        bool& is_new_context, uint64_t multi_file_processing_id=0);
    // Get a partially processed file context from the flow object
    FileContext* get_partially_processed_context(uint64_t file_id);
    // Remove a file from the flow object when processing is complete
    void remove_processed_file_context(uint64_t file_id);

    uint64_t get_new_file_instance();

    bool set_file_name(const uint8_t* fname, uint32_t name_size, uint64_t file_id=0,
        uint64_t multi_file_processing_id=0, const uint8_t* url=nullptr, uint32_t url_size=0);

    void set_sig_gen_state( bool enable )
    {
        gen_signature = enable;
    }

    void add_pending_file(uint64_t file_id);

    // This is used when there is only one file per session
    bool file_process(Packet* p, const uint8_t* file_data, int data_size, FilePosition,
        bool upload, size_t file_index = 0, const uint8_t* fname = nullptr, uint32_t name_size = 0);

    // This is used for each file context. Support multiple files per session
    bool file_process(Packet* p, uint64_t file_id, const uint8_t* file_data,
        int data_size, uint64_t offset, FileDirection, uint64_t multi_file_processing_id=0,
        FilePosition=SNORT_FILE_POSITION_UNKNOWN, const uint8_t* fname = nullptr, uint32_t name_size = 0,
        const uint8_t* url = nullptr, uint32_t url_size = 0, const std::string& host_name = "", const bool is_partial = false);

    bool is_file_processing_complete() const;

    static unsigned file_flow_data_id;

    void set_file_policy(FilePolicyBase* fp)
    {
        assert(fp);
        FilePolicyBase::delete_file_policy(file_policy);
        fp->add_ref();
        file_policy = fp;
    }
    FilePolicyBase* get_file_policy() { return file_policy; }

private:
#ifdef UNIT_TEST
    friend struct FFTestAccessor;
#endif
    void init_file_context(FileDirection, FileContext*);
    FileContext* find_main_file_context(FilePosition, FileDirection, size_t id = 0);
    // Free a retired FileContext and null any alias slots that referenced it.
    void retire_victim(FileContext* victim);
    FileContext* main_context = nullptr;
    FileContext* current_context = nullptr;
    uint64_t current_file_id = 0;
    uint64_t pending_file_id = 0;
    bool pending_resolution = false;
    bool gen_signature = false;
    Flow* flow = nullptr;
    FilePolicyBase* file_policy = nullptr;

    std::unordered_map<uint64_t, FileContext*> partially_processed_contexts;
    size_t cache_dup_count = 0;
    // Exact FileContext pointer scheduled for delayed deletion. May or may
    // not alias current_context.
    FileContext* deferred_delete_context = nullptr;
    FileEventGen events;
};
}
#endif
