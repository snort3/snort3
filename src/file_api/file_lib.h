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

// file_lib.h author Hui Cao <huica@cisco.com>

#ifndef FILE_LIB_H
#define FILE_LIB_H

// This will be basis of file class

#include <mutex>
#include <ostream>
#include <string>

#include "file_api/file_api.h"
#include "time/clock_defs.h"
#include "utils/util.h"

#define SNORT_FILE_TYPE_UNKNOWN          UINT16_MAX
#define SNORT_FILE_TYPE_CONTINUE         0

const std::string VerdictName[] =
{"Unknown", "Log", "Stop", "Block", "Reset", "Pending", "Stop Capture", "INVALID"};

class FileConfig;
class FileInspect;
class FileSegments;

namespace snort
{
class FileCapture;
class Flow;

class SO_PUBLIC FileInfo
{
public:
    virtual ~FileInfo();
    FileInfo() = default;
    FileInfo(const FileInfo& other);
    FileInfo& operator=(const FileInfo& other);
    uint32_t get_file_type() const;
    void set_file_type(uint64_t index);
    void set_file_name(const char* file_name, uint32_t name_size);
    void set_url(const char* url, uint32_t url_size);
    void set_host(const char* new_host_name, uint32_t host_size);

    void set_weak_url(const char* url_name, uint32_t url_size);
    void set_weak_file_name(const char* file_name, uint32_t name_size);

    const std::string& get_file_name() const;
    const std::string& get_url() const;
    const std::string& get_host_name() const;
    
    void unset_file_name();
    void reset_sha();
    // Whether file name has been set (could be empty file name)
    bool is_file_name_set() const { return file_name_set; }
    bool is_url_set() const { return url_set; }
    bool is_host_set() const { return host_set; }

    void set_file_size(uint64_t size);
    uint64_t get_file_size() const;
    uint64_t get_observed_bytes() const { return observed_bytes; }
    void set_file_direction(FileDirection dir);
    FileDirection get_file_direction() const;
    uint8_t* get_file_sig_sha256() const;
    std::string sha_to_string(const uint8_t* digest) const;
    void set_file_id(uint64_t index);
    uint64_t get_file_id() const;

    // Configuration functions
    void config_file_type(bool enabled);
    bool is_file_type_enabled();
    void config_file_signature(bool enabled);
    bool is_file_signature_enabled();
    void config_file_capture(bool enabled);
    bool is_file_capture_enabled();
    void set_policy_id(uint32_t id);
    uint32_t get_policy_id();
    void set_file_data(UserFileDataBase* fd);
    UserFileDataBase* get_file_data() const;
    void copy(const FileInfo& other, bool clear_data = true);
    void reset();
    void set_capture_file_data(const uint8_t* file_data, uint32_t size);
    // Preserve the file in memory until it is released
    // The file reserved will be returned and it will be detached from file context/session
    FileCaptureState reserve_file(FileCapture*& dest);
    int64_t get_max_file_capture_size();
    int64_t get_extracted_size() const { return extracted_size; }
    bool get_extracted_cutoff() const { return extracted_cutoff; }
    const std::string& get_extracted_name() const { return extracted_file_name; }
    void set_extracted_name(const std::string& name) { extracted_file_name = name; }
    void set_extracted_size(int64_t size) { extracted_size = size; }
    void set_extracted_cutoff(bool cutoff) { extracted_cutoff = cutoff; }

    FileState get_file_state() { return file_state; }

    FileVerdict verdict = FILE_VERDICT_UNKNOWN;
    bool processing_complete = false;
    std::recursive_mutex user_file_data_mutex;
    struct timeval pending_expire_time = {0, 0};

    void set_re_eval();
    bool has_to_re_eval();
    void unset_re_eval();

    void set_partial_flag(bool partial);
    bool is_partial_download() const;

    size_t get_serialized_size() const;
    void serialize(char* buffer, uint16_t buffer_len);
    void deserialize(const char* buffer, uint16_t buffer_len);

protected:
    std::string file_name;
    bool file_name_set = false;
    std::string url;
    bool url_set = false;
    std::string host_name;
    bool host_set = false;
    uint64_t file_size = 0;
    FileDirection direction = FILE_DOWNLOAD;
    uint32_t file_type_id = SNORT_FILE_TYPE_CONTINUE;
    uint8_t* sha256 = nullptr;
    bool is_sha256_set = false;
    uint64_t file_id = 0;
    FileCapture* file_capture = nullptr;
    bool file_type_enabled = false;
    bool file_signature_enabled = false;
    bool file_capture_enabled = false;
    FileState file_state = { FILE_CAPTURE_SUCCESS, FILE_SIG_PROCESSING };
    uint32_t policy_id = 0;
    UserFileDataBase* user_file_data = nullptr;

    // Flag which indicates that the file requires re-eval even though it was fully processed before.
    // If "true" and the policy was checked - has to be set to "false" again.
    bool re_eval = false;
    // Indicates that file transmission goes through 206 HTTP Partial Content
    bool is_partial = false;
    bool extracted_cutoff = false;
    uint64_t extracted_size = 0;
    std::string extracted_file_name;
    uint64_t observed_bytes = 0;
};

class SO_PUBLIC FileContext : public FileInfo
{
public:
    FileContext();
    FileContext (FileInspect* ins);
    ~FileContext() override;

    void check_policy(Flow*, FileDirection, FilePolicyBase*);

    // main processing functions

    // Return:
    //    true: continue processing/log/block this file
    //    false: ignore this file
    bool process(Packet*, const uint8_t* file_data, int data_size, FilePosition, FilePolicyBase*);
    bool process(Packet*, const uint8_t* file_data, int data_size, uint64_t offset, FilePolicyBase*,
        FilePosition position=SNORT_FILE_POSITION_UNKNOWN);
    // queued out-of-order data is charged to the flow that owns this context
    void init_segments(Flow* owner);
    void process_file_signature_sha256(const uint8_t* file_data, int data_size, FilePosition);
    void update_file_size(int data_size, FilePosition position);
    void stop_file_capture();
    FileCaptureState process_file_capture(const uint8_t* file_data, int data_size, FilePosition);
    void log_file_event(Flow*, FilePolicyBase*);
    FileVerdict file_signature_lookup(Packet*);

    void set_signature_state(bool gen_sig);

    //File properties
    uint64_t get_processed_bytes() const { return processed_bytes; }

    void print_file_sha256(std::ostream&);
    void print_file_name(std::ostream&);
    static void print_file_data(FILE* fp, const uint8_t* data, int len, int max_depth);
    void print(std::ostream&);
    char* get_UTF8_fname(size_t* converted_len);
    void set_not_cacheable() { cacheable = false; }
    bool is_cacheable() { return cacheable; }
    void refresh_from_cache(const FileInfo&);
    // cppcheck-suppress unusedFunction ; installed file-cache API accessor
    void pin() { ++in_use; }
    // cppcheck-suppress unusedFunction ; installed file-cache API accessor
    void unpin() { if ( in_use > 0 ) --in_use; }
    // cppcheck-suppress unusedFunction ; installed file-cache API accessor
    bool is_in_use() const { return in_use > 0; }
    void set_cache_dup() { cache_dup = true; }
    // cppcheck-suppress unusedFunction ; installed file-cache API accessor
    bool is_cache_dup() const { return cache_dup; }
    void set_limit_excluded() { limit_excluded = true; }
    bool is_limit_excluded() const { return limit_excluded; }
    bool segments_queued() const { return (file_segments != nullptr); }

    // Configuration functions
    void remove_segments();
    // cppcheck-suppress duplInheritedMember ; derived reset intentionally hides base reset for context-specific state
    void reset();
    void set_config(FileConfig* fc) { config = fc; }
    FileConfig* get_config() { return config; }
    // cppcheck-suppress unusedFunction ; installed file API accessor
    void set_inspector(FileInspect* ins) { inspector = ins; }
    FileInspect* get_inspector() { return inspector; }
    double get_duration() const { return duration; }  // Duration in seconds (fractional)
    void set_duration(double d) { duration = d; }
    const char* get_mime_type() const;
    const std::string& get_source() const { return source; }
    void set_source(Flow *flow);
    bool get_timedout() const { return timedout; }
    // cppcheck-suppress unusedFunction ; installed file API accessor
    void set_timedout() { timedout = true; }

private:
    void stop_file_capture_unlocked();
    void update_observed_bytes(int data_size);

    uint64_t processed_bytes = 0;
    void* file_type_context;
    void* file_signature_context;
    FileSegments* file_segments;
    FileInspect* inspector;
    FileConfig*  config;
    bool cacheable = true;
    bool cache_dup = false;
    bool limit_excluded = false;
    int in_use = 0;
    hr_time start_time = TIME_POINT_ZERO;
    double duration = 0.0;  // File processing duration in seconds (fractional)
    std::string source;
    bool timedout = false;
    bool force_adv_log = false;

    void finalize_file_type();
    void finish_signature_lookup(Packet*, bool, FilePolicyBase*);
    void find_file_type_from_ips(Packet*, const uint8_t *file_data, int data_size, FilePosition);
    void process_file_type(Packet*, const uint8_t* file_data, int data_size, FilePosition);
};
}
#endif
