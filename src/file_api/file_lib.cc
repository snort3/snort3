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
 **  Author(s):  Hui Cao <huica@cisco.com>
 **
 **  NOTES
 **  5.25.12 - Initial Source Code. Hcao
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "file_lib.h"

#include <openssl/evp.h>

#include <climits>
#include <iostream>
#include <iomanip>
#ifdef UNIT_TEST
#include <vector>
#endif

#include "detection/fp_detect.h"
#include "framework/data_bus.h"
#include "managers/inspector_manager.h"
#include "hash/hashes.h"
#include "helpers/utf.h"
#include "main/snort_config.h"
#include "packet_io/packet_tracer.h"
#include "profiler/profiler.h"
#include "protocols/packet.h"
#include "pub_sub/file_events.h"
#include "pub_sub/intrinsic_event_ids.h"
#include "time/packet_time.h"
#include "utils/util.h"
#ifdef UNIT_TEST
#include "catch/snort_catch.h"
#endif

#include "file_api.h"
#include "file_cache.h"
#include "file_capture.h"
#include "file_config.h"
#include "file_flows.h"
#include "file_inspect.h"
#include "file_module.h"
#include "file_segment.h"
#include "file_service.h"
#include "file_stats.h"

using namespace snort;

THREAD_LOCAL ProfileStats file_perf_stats;

//   - url:       4095 bytes, a practical ceiling for HTTP request URIs.
//   - file_name: file names are paths, bounded by PATH_MAX.
//   - host_name: a DNS name is at most 253 bytes (RFC 1035); 256 leaves slack.
static constexpr uint32_t FILE_URL_CAP  = 4095;
static constexpr uint32_t FILE_NAME_CAP = PATH_MAX;
static constexpr uint32_t FILE_HOST_CAP = 256;

static inline uint32_t file_clamp_len(uint32_t len, uint32_t cap)
{ return len > cap ? cap : len; }

// Convert UTF16-LE file name to UTF-8.
// Returns allocated name. Caller responsible for freeing the buffer.
char* FileContext::get_UTF8_fname(size_t* converted_len)
{
    FileCharEncoding encoding = get_character_encoding(file_name.c_str(), file_name.length());
    char* outbuf = nullptr;
    if (encoding == SNORT_CHAR_ENCODING_UTF_16LE)
    {
#ifdef HAVE_ICONV
        // UTF-16LE takes 2 or 4 bytes per character, UTF-8 can take max 4
        const size_t outbytesleft = (file_name.length() - UTF_16_LE_BOM_LEN) * 2;
        char* inbuf = (char*)snort_alloc(file_name.length());
        memcpy(inbuf, file_name.c_str(), file_name.length());
        outbuf = (char*)snort_alloc(outbytesleft + 1);
        char* const buf_start = outbuf;
        outbuf = UtfDecodeSession::convert_character_encoding("UTF-8", "UTF-16LE", inbuf + UTF_16_LE_BOM_LEN,
            outbuf, file_name.length() - UTF_16_LE_BOM_LEN, outbytesleft, converted_len);
        snort_free(inbuf);
        if (outbuf == nullptr)
        {
            snort_free(buf_start);
            return nullptr;
        }
#else
        *converted_len = (file_name.length()- UTF_16_LE_BOM_LEN) >> 1;
        outbuf = (char*)snort_alloc(*converted_len + 1);
        uint32_t i, k= 0;
        for ( i = UTF_16_LE_BOM_LEN; i < file_name.length(); i+=2, k++)
            outbuf[k] = (char)file_name[i];
        outbuf[k] = 0;
#endif
    }
    return outbuf;
}

FileInfo::~FileInfo ()
{
    if (user_file_data)
    {
        user_file_data_mutex.lock();
        delete user_file_data;
        set_file_data(nullptr);
        user_file_data_mutex.unlock();
    }

    if (sha256) {
        delete[] sha256;
        sha256 = nullptr;
    }
}

void FileInfo::copy(const FileInfo& other, bool clear_data)
{
    if (&other == this)
        return;

    if (other.sha256)
    {
        if (!sha256)
            sha256 = new uint8_t[SHA256_HASH_SIZE];
        memcpy( (char*)sha256, (const char*)other.sha256, SHA256_HASH_SIZE);
    }

    file_size = other.file_size;
    observed_bytes = other.observed_bytes;
    direction = other.direction;
    file_type_id = other.file_type_id;
    file_id = other.file_id;
    file_name = other.file_name;
    file_name_set = other.file_name_set;
    url = other.url;
    url_set = other.url_set;
    host_name = other.host_name;
    host_set = other.host_set;
    verdict = other.verdict;
    file_type_enabled = other.file_type_enabled;
    is_partial = other.is_partial;
    file_signature_enabled = other.file_signature_enabled;
    file_capture_enabled = other.file_capture_enabled;
    file_state = other.file_state;
    pending_expire_time = other.pending_expire_time;
    extracted_cutoff = other.extracted_cutoff;
    extracted_size = other.extracted_size;
    if (clear_data)
    {
        // only one copy of file capture
        file_capture = nullptr;
        policy_id = 0;
        delete user_file_data;
        user_file_data = nullptr;
    }
}

size_t FileInfo::get_serialized_size() const
{
    size_t size = sizeof(is_sha256_set)
        + sizeof(verdict) + sizeof(file_size) + sizeof(direction) + sizeof(file_id)
        + sizeof(file_type_id) + sizeof(file_state.capture_state)
        + sizeof(file_state.sig_state) + sizeof(policy_id)
        + sizeof(file_name_set) + sizeof(url_set) + sizeof(host_set)
        + sizeof(file_type_enabled) + sizeof(file_signature_enabled)
        + sizeof(file_capture_enabled) + sizeof(is_partial)
        + sizeof(observed_bytes);

    if (sha256)
        size += SHA256_HASH_SIZE;
    if (file_name_set)
        size += sizeof(uint32_t) + file_name.length();
    if (url_set)
        size += sizeof(uint32_t) + url.length();
    if (host_set)
        size += sizeof(uint32_t) + host_name.length();

    return size;
}

void FileInfo::serialize(char* buffer, uint16_t buffer_len)
{
    uint16_t offset = 0;
    auto write_bool = [&](bool val) {
        memcpy(buffer + offset, &val, sizeof(val));
        offset += sizeof(val);
    };

    auto write_string = [&](const std::string& str, bool is_set) {
        write_bool(is_set);
        if (is_set && offset < buffer_len)
        {
            uint32_t len = static_cast<uint32_t>(str.length());
            memcpy(buffer + offset, &len, sizeof(len));
            offset += sizeof(len);
            memcpy(buffer + offset, str.data(), len);
            offset += len;
        }
    };
    
    if (sha256)
        is_sha256_set = true;

    memcpy(buffer, &is_sha256_set, sizeof(is_sha256_set));
    offset += sizeof(is_sha256_set);

    if (is_sha256_set && sha256 && offset < buffer_len)
    {
        memcpy(buffer + offset, sha256, SHA256_HASH_SIZE);
        offset += SHA256_HASH_SIZE;
    }

    memcpy(buffer + offset, &verdict, sizeof(verdict));
    offset += sizeof(verdict);
    memcpy(buffer + offset, &file_size, sizeof(file_size)); 
    offset += sizeof(file_size);
    memcpy(buffer + offset, &direction, sizeof(direction)); 
    offset += sizeof(direction);
    memcpy(buffer + offset, &file_id, sizeof(file_id));
    offset += sizeof(file_id);
    memcpy(buffer + offset, &file_type_id, sizeof(file_type_id)); 
    offset += sizeof(file_type_id);
    memcpy(buffer + offset, &file_state.capture_state, sizeof(file_state.capture_state)); 
    offset += sizeof(file_state.capture_state);
    memcpy(buffer + offset, &file_state.sig_state, sizeof(file_state.sig_state)); 
    offset += sizeof(file_state.sig_state);
    memcpy(buffer + offset, &policy_id, sizeof(policy_id));
    offset += sizeof(policy_id);
    write_string(file_name, file_name_set);
    write_string(url, url_set);
    write_string(host_name, host_set);
    write_bool(file_type_enabled);
    write_bool(file_signature_enabled);
    write_bool(file_capture_enabled);
    write_bool(is_partial);
    memcpy(buffer + offset, &observed_bytes, sizeof(observed_bytes));
    offset += sizeof(observed_bytes);
}

void FileInfo::deserialize(const char* buffer, uint16_t buffer_len)
{
    uint16_t offset = 0;

    // Buffer is peer-supplied (MP sync), so every read is bounds-checked
    // against buffer_len; a short buffer ends the walk instead of reading on.
    auto read_fixed = [&](void* val, size_t size) {
        if (size > (size_t)(buffer_len - offset))
        {
            offset = buffer_len;
            return false;
        }
        memcpy(val, buffer + offset, size);
        offset += size;
        return true;
    };

    auto read_bool = [&](bool& val) {
        if (!read_fixed(&val, sizeof(val)))
            val = false;
    };

    // The declared string length is peer-supplied too: reject one that runs
    // past buffer_len and clamp to cap; still consume the full on-wire length.
    auto read_string = [&](std::string& str, bool& is_set, uint32_t cap) {
        read_bool(is_set);
        if (!is_set)
            return;
        uint32_t len = 0;
        if (!read_fixed(&len, sizeof(len)))
            return;
        if (len > (uint32_t)(buffer_len - offset))
        {
            offset = buffer_len;
            return;
        }
        str.assign(buffer + offset, file_clamp_len(len, cap));
        offset += len;
    };

    read_bool(is_sha256_set);

    if (is_sha256_set)
    {
        uint8_t hash[SHA256_HASH_SIZE];

        if (read_fixed(hash, sizeof(hash)))
        {
            if (!sha256)
                sha256 = new uint8_t[SHA256_HASH_SIZE];
            memcpy(sha256, hash, sizeof(hash));
        }
        else
            is_sha256_set = false;
    }

    read_fixed(&verdict, sizeof(verdict));
    read_fixed(&file_size, sizeof(file_size));
    read_fixed(&direction, sizeof(direction));
    read_fixed(&file_id, sizeof(file_id));
    read_fixed(&file_type_id, sizeof(file_type_id));
    read_fixed(&file_state.capture_state, sizeof(file_state.capture_state));
    read_fixed(&file_state.sig_state, sizeof(file_state.sig_state));
    read_fixed(&policy_id, sizeof(policy_id));
    read_string(file_name, file_name_set, FILE_NAME_CAP);
    read_string(url, url_set, FILE_URL_CAP);
    read_string(host_name, host_set, FILE_HOST_CAP);
    read_bool(file_type_enabled);
    read_bool(file_signature_enabled);
    read_bool(file_capture_enabled);
    read_bool(is_partial);
    if (offset + sizeof(observed_bytes) > buffer_len)
        return;

    memcpy(&observed_bytes, buffer + offset, sizeof(observed_bytes));
    offset += sizeof(observed_bytes);
}

FileInfo::FileInfo(const FileInfo& other)
{
    copy(other);
}

FileInfo& FileInfo::operator=(const FileInfo& other)
{
    // check for self-assignment
    if (&other == this)
        return *this;

    copy(other);
    return *this;
}

/*File properties*/

void FileInfo::set_file_name(const char* name, uint32_t name_size)
{
    if (name and name_size)
        file_name.assign(name, file_clamp_len(name_size, FILE_NAME_CAP));

    file_name_set = true;
}

void FileInfo::set_weak_file_name(const char* name, uint32_t name_size)
{
    if (name and name_size)
        file_name.assign(name, file_clamp_len(name_size, FILE_NAME_CAP));
}

void FileInfo::unset_file_name()
{
    file_name_set = false;
}

void FileInfo::reset_sha()
{
    if (sha256)
    {
        delete [] sha256;
        sha256 = nullptr;
        file_state.sig_state = FILE_SIG_PROCESSING;
    }
}

void FileInfo::set_url(const char* url_name, uint32_t url_size)
{
    if (url_name and url_size)
        url.assign(url_name, file_clamp_len(url_size, FILE_URL_CAP));

    url_set = true;
}

void FileInfo::set_weak_url(const char* url_name, uint32_t url_size)
{
    if (url_name and url_size)
        url.assign(url_name, file_clamp_len(url_size, FILE_URL_CAP));
}

void FileInfo::set_host(const char* new_host_name, uint32_t host_size)
{
    if (this->host_set)
        return;

    if (new_host_name and host_size)
    {
        host_name.assign(new_host_name, file_clamp_len(host_size, FILE_HOST_CAP));
        host_set = true;
    }
}

const std::string& FileInfo::get_host_name() const
{
    return host_name;
}

const std::string& FileInfo::get_file_name() const
{
    return file_name;
}

const std::string& FileInfo::get_url() const
{
    return url;
}

void FileInfo::set_file_size(uint64_t size)
{
    file_size = size;
}

uint64_t FileInfo::get_file_size() const
{
    return file_size;
}

void FileInfo::set_file_type(uint64_t id)
{
    file_type_id = id;
}

uint32_t FileInfo::get_file_type() const
{
    return file_type_id;
}

void FileInfo::set_file_id(uint64_t id)
{
    file_id = id;
}

uint64_t FileInfo::get_file_id() const
{
    return file_id;
}

void FileInfo::set_file_direction(FileDirection dir)
{
    direction = dir;
}

FileDirection FileInfo::get_file_direction() const
{
    return direction;
}

uint8_t* FileInfo::get_file_sig_sha256() const
{
    return (sha256);
}

std::string FileInfo::sha_to_string(const uint8_t* digest) const
{
    const uint8_t conv[] = "0123456789ABCDEF";
    const uint8_t* index;
    const uint8_t* end;
    std::string sha_out;

    index = digest;
    end = index + SHA256_HASH_SIZE;

    while (index < end)
    {
        sha_out.push_back(conv[((*index & 0xFF)>>4)]);
        sha_out.push_back(conv[((*index & 0xFF)&0x0F)]);
        index++;
    }

    return sha_out;
}

void FileInfo::config_file_type(bool enabled)
{
    file_type_enabled = enabled;
}

bool FileInfo::is_file_type_enabled()
{
    return file_type_enabled;
}

void FileInfo::config_file_signature(bool enabled)
{
    file_signature_enabled = enabled;
}

bool FileInfo::is_file_signature_enabled()
{
    return file_signature_enabled;
}

void FileInfo::config_file_capture(bool enabled)
{
    file_capture_enabled = enabled;
}

bool FileInfo::is_file_capture_enabled()
{
    return file_capture_enabled;
}

void FileInfo::set_policy_id(uint32_t id)
{
    policy_id = id;
}

uint32_t FileInfo::get_policy_id()
{
    return policy_id;
}

FileCaptureState FileInfo::reserve_file(FileCapture*& dest)
{
    std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);

    if (!file_capture)
        return FileCapture::error_capture(FILE_CAPTURE_FAIL);

    FileCaptureState state = file_capture->reserve_file(this);

    if (state == FILE_CAPTURE_SUCCESS)
        extracted_size = file_capture->get_file_capture_size();
    config_file_capture(false);
    dest = file_capture;
    file_capture = nullptr;

    return state;
}

int64_t FileInfo::get_max_file_capture_size()
{
    return (file_capture ? file_capture->get_max_file_capture_size() : 0);
}

void FileInfo::set_file_data(UserFileDataBase* fd)
{
    user_file_data = fd;
}

// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
void FileInfo::set_capture_file_data(const uint8_t* file_data, uint32_t size)
{
    std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);
    if (file_capture)
        file_capture->set_data(file_data, size);
}

UserFileDataBase* FileInfo::get_file_data() const
{
    return user_file_data;
}

FileContext::FileContext () : start_time(SnortClock::now())
{
    file_type_context = nullptr;
    file_signature_context = nullptr;
    file_capture = nullptr;
    file_segments = nullptr;

    inspector = static_cast<FileInspect*>(InspectorManager::acquire_file_inspector());

    if (inspector and SnortConfig::get_conf())
        config = inspector->config;
    else
        config = nullptr;
}

FileContext::~FileContext ()
{
    if (file_signature_context)
        EVP_MD_CTX_free((EVP_MD_CTX*)file_signature_context);

    if (file_capture)
        stop_file_capture();

    delete file_segments;

    if (inspector)
        InspectorManager::release(inspector);
}

void FileContext::refresh_from_cache(const FileInfo& cached)
{
    const uint64_t current_observed_bytes = observed_bytes;
    copy(cached, false);
    observed_bytes = current_observed_bytes;
}

/* stop file type identification */
inline void FileContext::finalize_file_type()
{
    if (SNORT_FILE_TYPE_CONTINUE ==  file_type_id)
        file_type_id = SNORT_FILE_TYPE_UNKNOWN;
    file_type_context = nullptr;
}

const char* FileContext::get_mime_type() const
{
    const FileConfig* conf = get_file_config();
    if (SNORT_FILE_TYPE_UNKNOWN != file_type_id and SNORT_FILE_TYPE_CONTINUE != file_type_id and conf)
    {
        const FileMeta* info = conf->get_rule_from_id(file_type_id);
        return info != nullptr ? info->type.c_str() : "";
    }

    return "";
}

void FileContext::set_source(Flow *flow)
{
    source = (flow && flow->service ? std::string(flow->service) : std::string());
}

void FileContext::log_file_event(Flow* flow, FilePolicyBase* policy)
{
    // log file event either when filename is set or if it is a asymmetric flow
    if ( is_file_name_set() or !flow->two_way_traffic() )
    {
        bool log_needed = true;

        switch (verdict)
        {
        case FILE_VERDICT_LOG:
            // Log file event through data bus
            DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FILE_VERDICT, (const uint8_t*)"LOG", 3, flow);
            break;

        case FILE_VERDICT_BLOCK:
            // can't block session inside a session
            DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FILE_VERDICT, (const uint8_t*)"BLOCK", 5, flow);
            break;

        case FILE_VERDICT_REJECT:
            DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FILE_VERDICT, (const uint8_t*)"RESET", 5, flow);
            break;
        default:
            log_needed = false;
            break;
        }

        user_file_data_mutex.lock();

        if (policy and log_needed and user_file_data and !force_adv_log)
            policy->log_file_action(flow, this, FILE_ACTION_DEFAULT);

        user_file_data_mutex.unlock();

        if (processing_complete or force_adv_log or log_needed)
        {
            hr_time now = SnortClock::now();
            duration = (TO_USECS(now - start_time)) / 1000000.0;  // Convert microseconds to seconds

            FileEvent file_event(*this);
            {
                std::lock_guard<std::recursive_mutex> udlock(user_file_data_mutex);
                set_source(flow);
                file_event.snapshot();
            }
            DataBus::publish(get_file_adv_pub_id(), FileEventIds::FILE_COMPLETE, file_event, flow);

            std::string filename = file_event.get_filename();
            size_t fname_len = filename.length();
            FileCharEncoding encoding = get_character_encoding(filename.c_str(), fname_len);

            FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
                "File advance log: fuid-%" PRIu64 ", source-%s, mime type-%s, file name-%s,"
                " duration-%f, is orig-%d, seen bytes-%" PRIu64 ", total bytes-%" PRIu64 ","
                " timedout-%d, sha256-%s, extracted name-%s, extracted cutoff-%d,"
                " extracted size-%" PRIu64 "\n", file_event.get_fuid(),
                file_event.get_source().c_str(), file_event.get_mime_type(),
                (encoding == SNORT_CHAR_ENCODING_UTF_16LE) ? "" : filename.c_str(), file_event.get_duration(),
                file_event.get_is_orig(), file_event.get_seen_bytes(),
                file_event.get_total_bytes(), file_event.get_timedout(),
                file_event.get_sha256().c_str(), (encoding == SNORT_CHAR_ENCODING_UTF_16LE) ? "" : file_event.get_extracted_name().c_str(),
                file_event.get_extracted_cutoff(), file_event.get_extracted_size());
            start_time = SnortClock::now();
        }

        if ( config->trace_type and !force_adv_log )
        {
            std::lock_guard<std::recursive_mutex> udlock(user_file_data_mutex);
            print(std::cout);
        }
    }
}

FileVerdict FileContext::file_signature_lookup(Packet* p)
{
    Flow* flow = p->flow;

    if (get_file_sig_sha256())
    {
        FilePolicyBase* policy = FileFlows::get_file_policy(flow);

        if (policy)
            return policy->signature_lookup(p, this);
    }

    return FILE_VERDICT_UNKNOWN;
}

void FileContext::finish_signature_lookup(Packet* p, bool final_lookup, FilePolicyBase* policy)
{
    Flow* flow = p->flow;

    if (get_file_sig_sha256())
    {
        verdict = policy->signature_lookup(p, this);
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL,
            p, "finish signature lookup verdict %d\n", verdict);
        if ( verdict != FILE_VERDICT_UNKNOWN || final_lookup )
        {
            FileCache* file_cache = FileService::get_file_cache();
            if (file_cache)
                file_cache->apply_verdict(p, this, verdict, false, policy);

            if ( PacketTracer::is_active() and ( verdict == FILE_VERDICT_BLOCK
                    or verdict == FILE_VERDICT_REJECT ))
            {
                PacketTracer::log("File: signature lookup verdict %s\n",
                    verdict == FILE_VERDICT_BLOCK ? "block" : "reject");
            }
            log_file_event(flow, policy);
            config_file_signature(false);
            file_stats->signatures_processed[get_file_type()][get_file_direction()]++;
        }
        else
        {
            // cppcheck-suppress knownConditionTrueFalse ; completion and verdict depend on file processing
            if ( processing_complete and (verdict == FILE_VERDICT_UNKNOWN ))
            {
                force_adv_log = true;
                log_file_event(flow, policy);
                force_adv_log = false;
            }
            {
                std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);
                snort_free(sha256);
                sha256 = nullptr;
            }
        }
    }
}

void FileContext::set_signature_state(bool gen_sig)
{
    if ( gen_sig )
    {
        if ( sha256 )
        {
            snort_free(sha256);
            sha256 = nullptr;
        }

        file_state.sig_state = FILE_SIG_FLUSH;
    }
    else
        file_state.sig_state = FILE_SIG_PROCESSING;
}

void FileContext::check_policy(Flow* flow, FileDirection dir, FilePolicyBase* policy)
{
    file_counts.files_total++;
    set_file_direction(dir);
    policy->policy_check(flow, this);
}

void FileInfo::set_partial_flag(bool partial)
{
    is_partial = partial;
}

bool FileInfo::is_partial_download() const
{
    return is_partial;
}

void FileInfo::reset()
{
    verdict = FILE_VERDICT_UNKNOWN;
    processing_complete = false;
    reset_sha();
    pending_expire_time.tv_sec = 0;
    pending_expire_time.tv_usec = 0;
}

void FileInfo::set_re_eval()
{
    re_eval = true;
}

bool FileInfo::has_to_re_eval()
{
    return re_eval;
}

void FileInfo::unset_re_eval()
{
    re_eval = false;
}

void FileContext::remove_segments()
{
    if (file_segments == nullptr)
        return;
    delete file_segments;
    file_segments = nullptr;
}

// cppcheck-suppress duplInheritedMember ; derived reset intentionally hides base reset for context-specific state
void FileContext::reset()
{
    verdict = FILE_VERDICT_UNKNOWN;
    processing_complete = false;
    reset_sha();
    remove_segments();
    start_time = SnortClock::now();
    force_adv_log = false;
}

/*
 * Return:
 *    true: continue processing/log/block this file
 *    false: ignore this file
 */
bool FileContext::process(Packet* p, const uint8_t* file_data, int data_size,
    FilePosition position, FilePolicyBase* policy)
{
    Profile profile(file_perf_stats);
    Flow* flow = p->flow;

    if ( data_size < 0 )
        return true;

    update_observed_bytes(data_size);

    if ( config->trace_stream )
    {
        FileContext::print_file_data(stdout, file_data, data_size,
            config->show_data_depth);
    }

    file_counts.file_data_total += data_size;

    if ((!is_file_type_enabled()) and (!is_file_signature_enabled()))
    {
        update_file_size(data_size, position);
        processing_complete = true;
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL,
            p, "File: Type and Sig not enabled\n");
        if (PacketTracer::is_active())
            PacketTracer::log("File: Type and Sig not enabled\n");
        return false;
    }

    if (processing_complete and position != SNORT_FILE_FULL)
    {
        processed_bytes += data_size;
        return true;
    }

    if (cacheable and (FileService::get_file_cache()->cached_verdict_lookup(p, this, policy, file_data, data_size) !=
        FILE_VERDICT_UNKNOWN))
    {
        file_counts.file_cache_hits++;
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL,
            p, "file process completed in file context process\n");
        processed_bytes += data_size;
        if (verdict != FILE_VERDICT_PENDING)
            processing_complete = true;
        return true;
    }
    else if (cacheable)
        file_counts.file_cache_misses++;

    /*file type id*/
    if (is_file_type_enabled())
    {
        process_file_type(p, file_data, data_size, position);

        /*Don't care unknown file type*/
        if (get_file_type() == SNORT_FILE_TYPE_UNKNOWN)
        {
            config_file_type(false);
            config_file_signature(false);
            update_file_size(data_size, position);
            processing_complete = true;
            stop_file_capture();
            FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, p,
                "File: Type unknown\n");
            if (PacketTracer::is_active())
                PacketTracer::log("File: Type unknown\n");
            return false;
        }

        if (get_file_type() != SNORT_FILE_TYPE_CONTINUE)
        {
            FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, p,
                "File: Type-%s found\n", file_type_name(get_file_type()).c_str());
            if (PacketTracer::is_active())
                PacketTracer::log("File: Type-%s found\n",
                    file_type_name(get_file_type()).c_str());
            config_file_type(false);

            if (!(is_file_signature_enabled()))
            {
                FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, p,
                   "File: signature config is disabled\n");
                if (PacketTracer::is_active())
                {
                    PacketTracer::log("File: signature config is disabled\n");
                }
            }

            file_stats->files_processed[get_file_type()][get_file_direction()]++;
            //Check file type based on file policy
            FileVerdict v = policy->type_lookup(p, this);
            if ( v != FILE_VERDICT_UNKNOWN )
            {
                if (v == FILE_VERDICT_STOP)
                    config_file_signature(false);
                FileCache* file_cache = FileService::get_file_cache();
                if (file_cache)
                    file_cache->apply_verdict(p, this, v, false, policy);

                if ( PacketTracer::is_active() and ( v == FILE_VERDICT_BLOCK
                        or v == FILE_VERDICT_REJECT ))
                {
                    FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, p,
                       "File: file type verdict %s\n", v == FILE_VERDICT_BLOCK ? "block" : "reject");
                    PacketTracer::log("File: file type verdict %s\n",
                        v == FILE_VERDICT_BLOCK ? "block" : "reject");
                }
            }

            log_file_event(flow, policy);
        }
    }

    /* file signature calculation */
    if (is_file_signature_enabled())
    {
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, p,
            "file signature is enabled\n");
        if (!sha256)
            process_file_signature_sha256(file_data, data_size, position);

        file_stats->data_processed[get_file_type()][get_file_direction()]
            += data_size;

        update_file_size(data_size, position);

        if ( config->trace_signature )
            print_file_sha256(std::cout);

        /*Fails to capture, when out of memory or size limit, need lookup*/
        if (is_file_capture_enabled())
        {
            process_file_capture(file_data, data_size, position);
        }

        finish_signature_lookup(p, ( file_state.sig_state != FILE_SIG_FLUSH ), policy);

        if (file_state.sig_state == FILE_SIG_DEPTH_FAIL)
        {
            verdict = policy->signature_lookup(p, this);
            if ( verdict != FILE_VERDICT_UNKNOWN )
            {
                FileCache* file_cache = FileService::get_file_cache();
                if (file_cache)
                    file_cache->apply_verdict(p, this , verdict, false, policy);

                log_file_event(flow, policy);
            }
            else
            {
                FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, p,
                    "File: Sig depth exceeded\n");
                if (PacketTracer::is_active())
                    PacketTracer::log("File: Sig depth exceeded\n");

                force_adv_log = true;
                log_file_event(flow, policy);
                force_adv_log = false;
                return false;
            }
        }
    }
    else
    {
        update_file_size(data_size, position);
    }

    return true;
}

void FileContext::init_segments(Flow* owner)
{
    if (!file_segments)
        file_segments = new FileSegments(this, owner);
}

bool FileContext::process(Packet* p, const uint8_t* file_data, int data_size,
    uint64_t offset, FilePolicyBase* policy, FilePosition position)
{
    if (!file_segments)
        file_segments = new FileSegments(this, nullptr);
    return file_segments->process(p, file_data, data_size, offset, policy, position);
}

/*
 * Main File type processing function
 * We use file type context to decide file type across packets
 *
 * File type detection is completed either when
 * 1) file is completed or
 * 2) file type depth is reached or
 * 3) file magics are exhausted in depth
 *
 */
void FileContext::find_file_type_from_ips(Packet* pkt, const uint8_t* file_data, int data_size,
    FilePosition position)
{
    bool depth_exhausted = false;

    if ((int64_t)processed_bytes + data_size >= config->file_type_depth)
    {
        data_size = config->file_type_depth - processed_bytes;
        if (data_size < 0)
	        return;
        depth_exhausted = true;
    }
    const FileConfig* const conf = get_file_config();
    Packet *p = DetectionEngine::set_next_packet(pkt);
    DetectionEngine de;
    p->flow = pkt->flow;

    p->context->file_data = { file_data, (unsigned int)data_size };
    p->context->file_pos = processed_bytes;
    p->context->file_type_process = true;
    p->context->set_snort_protocol_id(conf->snort_protocol_id);
    p->packet_flags |= PKT_ALLOW_MULTIPLE_DETECT;
    p->proto_bits |= PROTO_BIT__PDU;

    // The regular set_current_file_context() cannot be used here: it engages
    // deferred-delete (would free a context still owned via
    // partially_processed_contexts) and clears current_file_id (would break
    // the matched restore).
    FileFlows* files = FileFlows::get_file_flows(p->flow, false);
    FileFlows::CurrentContextSlot saved;
    bool did_swap = false;
    if (files)
    {
        const FileContext* context = files->get_current_file_context();
        if (!context or context != this)
        {
            saved = files->swap_current_file_context_no_delete(this);
            did_swap = true;
        }
    }
    fp_eval_service_group(p, conf->snort_protocol_id);
    /* Check whether file transfer is done or type depth is reached */
    if ((position == SNORT_FILE_END) || (position == SNORT_FILE_FULL) || depth_exhausted)
        finalize_file_type();
    if (did_swap)
    {
        // Re-entrant fp_eval_service_group may have replaced current_context;
        // don't overwrite whatever it installed with a possibly-stale saved.ctx.
        if (files->get_current_file_context() == this)
            files->restore_current_file_context_no_delete(saved);
    }
}

void FileContext::process_file_type(Packet* pkt,const uint8_t* file_data, int data_size,
    FilePosition position)
{
    /* file type already found and no magics to continue */
    if (SNORT_FILE_TYPE_CONTINUE == file_type_id)
        find_file_type_from_ips(pkt, file_data, data_size, position);
}

void FileContext::process_file_signature_sha256(const uint8_t* file_data, int data_size,
    FilePosition position)
{
    std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);

    if ((int64_t)processed_bytes + data_size > config->file_signature_depth)
    {
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL, GET_CURRENT_PACKET,
            "process_file_signature_sha256:FILE_SIG_DEPTH_FAIL\n");
        file_state.sig_state = FILE_SIG_DEPTH_FAIL;
        file_counts.file_sig_depth_exceeded++;
        return;
    }

    FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
        "processing file signature position: %d sig state %d \n", position, file_state.sig_state);
    switch (position)
    {
    case SNORT_FILE_START:
    {
        if (!file_signature_context)
            file_signature_context = EVP_MD_CTX_new();

        EVP_MD_CTX* ctx = (EVP_MD_CTX*)file_signature_context;
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx, file_data, data_size);
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "position is start of file\n");
        if (file_state.sig_state == FILE_SIG_FLUSH)
        {
            if (!sha256)
                sha256 = (uint8_t*)snort_alloc(SHA256_HASH_SIZE);
            EVP_MD_CTX* tmp = EVP_MD_CTX_new();
            if (tmp && EVP_MD_CTX_copy_ex(tmp, ctx) == 1)
            {
                unsigned int out_len = 0;
                EVP_DigestFinal_ex(tmp, sha256, &out_len);
            }
            if (tmp)
                EVP_MD_CTX_free(tmp);
        }
        break;
    }

    case SNORT_FILE_MIDDLE:
    {
        if (!file_signature_context)
            return;
        EVP_MD_CTX* ctx = (EVP_MD_CTX*)file_signature_context;
        EVP_DigestUpdate(ctx, file_data, data_size);
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "position is middle of the file\n");
        if (file_state.sig_state == FILE_SIG_FLUSH)
        {
            if (!sha256)
                sha256 = (uint8_t*)snort_alloc(SHA256_HASH_SIZE);
            EVP_MD_CTX* tmp = EVP_MD_CTX_new();
            if (tmp && EVP_MD_CTX_copy_ex(tmp, ctx) == 1)
            {
                unsigned int out_len = 0;
                EVP_DigestFinal_ex(tmp, sha256, &out_len);
            }
            if (tmp)
                EVP_MD_CTX_free(tmp);
        }
        break;
    }

    case SNORT_FILE_END:
    {
        if (!file_signature_context)
            return;
        EVP_MD_CTX* ctx = (EVP_MD_CTX*)file_signature_context;
        EVP_DigestUpdate(ctx, file_data, data_size);
        sha256 = new uint8_t[SHA256_HASH_SIZE];
        unsigned int out_len = 0;
        EVP_DigestFinal_ex(ctx, sha256, &out_len);
        file_state.sig_state = FILE_SIG_DONE;
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "position is end of the file\n");
        break;
    }

    case SNORT_FILE_FULL:
    {
        if (!file_signature_context)
            file_signature_context = EVP_MD_CTX_new();
        EVP_MD_CTX* ctx = (EVP_MD_CTX*)file_signature_context;
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx, file_data, data_size);
        sha256 = new uint8_t[SHA256_HASH_SIZE];
        unsigned int out_len = 0;
        EVP_DigestFinal_ex(ctx, sha256, &out_len);
        file_state.sig_state = FILE_SIG_DONE;
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "position is full file\n");
        break;
    }

    default:
        break;
    }
}

FileCaptureState FileContext::process_file_capture(const uint8_t* file_data,
    int data_size, FilePosition position)
{
    std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);

    if (!file_capture)
    {
        file_capture = new FileCapture(config->capture_min_size,
            config->capture_max_size);
    }

    file_state.capture_state =
        file_capture->process_buffer(file_data, data_size, position);

    if (file_state.capture_state != FILE_CAPTURE_SUCCESS)
        stop_file_capture_unlocked();

    return file_state.capture_state;
}

void FileContext::stop_file_capture()
{
    std::lock_guard<std::recursive_mutex> lock(user_file_data_mutex);
    stop_file_capture_unlocked();
}

void FileContext::stop_file_capture_unlocked()
{
    if (file_capture)
    {
        FileCapture* capture = file_capture;
        file_capture = nullptr;
        delete capture;
    }

    config_file_capture(false);
}

void FileContext::update_file_size(int data_size, FilePosition position)
{
    if (data_size < 0)
        return;

    update_observed_bytes(data_size);
    processed_bytes += static_cast<uint64_t>(data_size);

    if (trace_enabled(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL))
        FILE_DEBUG(file_trace, DEFAULT_TRACE_OPTION_ID, TRACE_DEBUG_LEVEL, GET_CURRENT_PACKET,
            "Updating file size of file_id %" PRIu64 " at position %d with processed_bytes %" PRIu64 "\n",
            file_id, position, processed_bytes);

    if ((position == SNORT_FILE_END)or (position == SNORT_FILE_FULL))
    {
        file_size = processed_bytes;
        processed_bytes = 0;
        processing_complete = true;
    }
    else if ((position == SNORT_FILE_MIDDLE) and sha256)
    {
        file_size = processed_bytes;
    }
}

void FileContext::update_observed_bytes(int data_size)
{
    if (data_size < 0)
        return;

    observed_bytes = processed_bytes + static_cast<uint64_t>(data_size);
}

void FileContext::print_file_data(FILE* fp, const uint8_t* data, int len, int max_depth)
{
    if (max_depth < len)
        len = max_depth;

    fprintf(fp,"Show length: %d \n", len);

    int pos = 0;
    char str[18];
    for (int i=0; i<len; i++)
    {
        char c = (char)data[i];
        if (isprint(c) and (c == ' ' or !isspace(c)))
            str[pos] = c;
        else
            str[pos] = '.';
        pos++;
        fprintf(fp, "%02X ", data[i]);

        if (pos == 17)
        {
            str[pos] = 0;
            fprintf(fp, "  %s\n", str);
            pos = 0;
        }
        else if (pos == 8)
        {
            str[pos] = ' ';
            pos++;
            fprintf(fp, "%s", " ");
        }
    }
    if (pos)
    {
        str[pos] = 0;
        for (; pos < 17; pos++)
        {
            if (pos == 8)
            {
                pos++;
                fprintf(fp, "%s", "    ");
            }
            else
            {
                fprintf(fp, "%s", "   ");
            }
        }
        fprintf(fp, "  %s\n", str);
    }
}

/*
 * Print a 32-byte hash value.
 */
void FileContext::print_file_sha256(std::ostream& log)
{
    const unsigned char* hash = sha256;

    if (!sha256)
        return;

    std::ios::fmtflags f(log.flags());
    log <<"SHA256: ";
    for (int i = 0; i < SHA256_HASH_SIZE; i+=2)
    {
        log << std::setfill('0') << std::setw(2) << std::hex << std::uppercase << (int)hash[i];
        log << std::setfill('0') << std::setw(2) << std::hex << std::uppercase << (int)hash[i+1];
        if (i < SHA256_HASH_SIZE - 2)
            log << ' ';
    }

    log << std::endl;
    log.flags(f);
}

void FileContext::print_file_name(std::ostream& log)
{
    size_t fname_len = file_name.length();
    if (!fname_len)
        return;

    char* outbuf = get_UTF8_fname(&fname_len);
    const char* fname  = (outbuf != nullptr) ? outbuf : file_name.c_str();

    if (!PacketTracer::is_daq_activated())
    	log << "File name: ";

    size_t pos = 0;
    while (pos < fname_len)
    {
        if (isprint((int)fname[pos]))
        {
            log << fname[pos];
            pos++;
        }
        else
        {
            log << "|";
            bool add_space = false;
            while ((pos < fname_len) && !isprint((int)fname[pos]))
            {
                int ch = 0xff & fname[pos];
                if (add_space)
                    log << " ";
                else
                    add_space = true;
                log << std::uppercase << std::setfill('0') << std::setw(2) << std::hex << ch;
                pos++;
            }
            log << "|" << std::dec;
        }
    }

    if (!PacketTracer::is_daq_activated())
    	log << std::endl;

    if (outbuf)
        snort_free(outbuf);
}

void FileContext::print(std::ostream& log)
{
    print_file_name(log);
    if (url.length() > 0)
        log << "File URI: "<< url << std::endl;
    if (host_name.length() > 0)
        log << "Host name: "<< host_name << std::endl;
    log << "File type: " << config->file_type_name(file_type_id)
        << '('<< file_type_id  << ')' << std::endl;
    log << "File size: " << file_size << std::endl;
    log << "Processed size: " << processed_bytes << std::endl;
}

//--------------------------------------------------------------------------
// unit tests
//--------------------------------------------------------------------------

#ifdef UNIT_TEST

class FI_TEST : public FileInfo
{
public:
    void set_observed_bytes(uint64_t size)
    { observed_bytes = size; }
};

TEST_CASE ("observed bytes are copied with file information", "[file_info]")
{
    FI_TEST original;
    original.set_observed_bytes(12345);

    FI_TEST copied;
    copied.copy(original);

    CHECK (12345 == copied.get_observed_bytes());
}

TEST_CASE ("observed bytes track the current processing pass", "[file_info]")
{
    constexpr uint64_t cached_observed_size = 16;
    constexpr int first_chunk_size = 32;
    constexpr int final_chunk_size = 8;
    constexpr int completed_size = first_chunk_size + final_chunk_size;

    FI_TEST cached;
    cached.set_observed_bytes(cached_observed_size);

    FileContext current;
    current.copy(cached);

    current.update_file_size(first_chunk_size, SNORT_FILE_START);

    CHECK (first_chunk_size == current.get_processed_bytes());
    CHECK (first_chunk_size == current.get_observed_bytes());
    CHECK (0 == current.get_file_size());
    CHECK (false == current.processing_complete);

    current.update_file_size(final_chunk_size, SNORT_FILE_END);

    CHECK (0 == current.get_processed_bytes());
    CHECK (completed_size == current.get_observed_bytes());
    CHECK (completed_size == current.get_file_size());
    CHECK (true == current.processing_complete);
}

TEST_CASE ("completed cached file tracks continuation bytes", "[file_info]")
{
    constexpr int cached_chunk_size = 11;
    constexpr int second_chunk_size = 17;
    constexpr int third_chunk_size = 23;
    constexpr int size_after_second_chunk =
        cached_chunk_size + second_chunk_size;
    constexpr int final_observed_size =
        cached_chunk_size + second_chunk_size + third_chunk_size;

    FileConfig config;
    FileContext current;
    Packet packet(false);
    const uint8_t data[third_chunk_size] = {};

    current.set_config(&config);
    current.config_file_signature(true);

    current.update_file_size(cached_chunk_size, SNORT_FILE_START);
    current.verdict = FILE_VERDICT_LOG;
    current.processing_complete = true;

    CHECK (cached_chunk_size == current.get_processed_bytes());
    CHECK (cached_chunk_size == current.get_observed_bytes());

    // cppcheck-suppress comparisonOfFuncReturningBoolError
    REQUIRE (current.process(&packet, data, second_chunk_size,
        SNORT_FILE_MIDDLE, nullptr));
    CHECK (size_after_second_chunk == current.get_processed_bytes());
    CHECK (size_after_second_chunk == current.get_observed_bytes());

    // cppcheck-suppress comparisonOfFuncReturningBoolError
    REQUIRE (current.process(&packet, data, third_chunk_size,
        SNORT_FILE_END, nullptr));
    CHECK (final_observed_size == current.get_processed_bytes());
    CHECK (final_observed_size == current.get_observed_bytes());
}

TEST_CASE ("cache refresh preserves current-pass observed bytes", "[file_info]")
{
    FI_TEST active;
    active.set_observed_bytes(32);

    FileContext current;
    current.copy(active);

    FI_TEST cached;
    cached.set_file_id(7);
    cached.set_observed_bytes(64);
    current.refresh_from_cache(cached);

    CHECK (7 == current.get_file_id());
    CHECK (32 == current.get_observed_bytes());
}

TEST_CASE ("unset_file_name", "[file_info]")
{
    FI_TEST info;
    info.set_file_name("test", 4);

    CHECK (true == info.is_file_name_set());

    info.unset_file_name();
    CHECK (false == info.is_file_name_set());
}

TEST_CASE ("get_url", "[file_info]")
{
    FI_TEST info;
    info.set_url("/var/tmp/test.pdf", 17);
    CHECK (info.get_url() == std::string("/var/tmp/test.pdf"));
}

TEST_CASE ("reset", "[file_info]")
{
    FI_TEST info;
    info.verdict = FILE_VERDICT_BLOCK;
    info.processing_complete = true;
    info.set_file_name("test", 4);
    info.set_file_size(123);

    info.reset();

    CHECK (false == info.processing_complete);
    CHECK (FILE_VERDICT_UNKNOWN == info.verdict);
    CHECK (true == info.is_file_name_set());
    CHECK (std::string("test") == info.get_file_name());
    CHECK (123 == info.get_file_size());
}

TEST_CASE ("re_eval", "[file_info]")
{
    FI_TEST info;
    CHECK (false == info.has_to_re_eval());
    info.set_re_eval();
    CHECK (true == info.has_to_re_eval());
    info.unset_re_eval();
    CHECK (false == info.has_to_re_eval());
}

TEST_CASE ("is_partial", "[file_info]")
{
    FI_TEST info;
    CHECK (false == info.is_partial_download());
    info.set_partial_flag(true);
    CHECK (true == info.is_partial_download());
    info.set_partial_flag(false);
    CHECK (false == info.is_partial_download());
}

TEST_CASE ("get_serialized_size_no_strings", "[file_info]")
{
    FI_TEST info;
    info.set_file_id(12345);
    info.set_file_size(1000);
    info.set_file_direction(FILE_UPLOAD);

    size_t expected_size = info.get_serialized_size();
    CHECK (expected_size > 0);

    char* buffer = new char[expected_size + 100];
    memset(buffer, 0xAB, expected_size + 100);
    info.serialize(buffer, static_cast<uint16_t>(expected_size));

    for (size_t i = expected_size; i < expected_size + 100; i++)
        CHECK (static_cast<char>(0xAB) == buffer[i]);

    delete[] buffer;
}

TEST_CASE ("get_serialized_size_with_filename", "[file_info]")
{
    FI_TEST info;
    info.set_file_name("test_file.txt", 13);

    size_t expected_size = info.get_serialized_size();

    char* buffer = new char[expected_size + 100];
    memset(buffer, 0xAB, expected_size + 100);
    info.serialize(buffer, static_cast<uint16_t>(expected_size));

    for (size_t i = expected_size; i < expected_size + 100; i++)
        CHECK (static_cast<char>(0xAB) == buffer[i]);

    delete[] buffer;
}

TEST_CASE ("get_serialized_size_with_all_strings", "[file_info]")
{
    FI_TEST info;
    info.set_file_name("document.pdf", 12);
    info.set_url("https://example.org/document.pdf", 32);
    info.set_host("example.org", 11);

    size_t expected_size = info.get_serialized_size();

    char* buffer = new char[expected_size + 100];
    memset(buffer, 0xAB, expected_size + 100);
    info.serialize(buffer, static_cast<uint16_t>(expected_size));

    for (size_t i = expected_size; i < expected_size + 100; i++)
        CHECK (static_cast<char>(0xAB) == buffer[i]);

    delete[] buffer;
}

TEST_CASE ("serialize_deserialize_roundtrip", "[file_info]")
{
    FI_TEST original;
    original.set_file_id(98765);
    original.set_file_size(123456789);
    original.set_observed_bytes(987654321);
    original.set_file_direction(FILE_DOWNLOAD);
    original.set_file_name("roundtrip.bin", 13);
    original.set_url("https://test.example.com/roundtrip.bin", 38);

    size_t buffer_size = original.get_serialized_size();
    char* buffer = new char[buffer_size];
    original.serialize(buffer, static_cast<uint16_t>(buffer_size));

    FI_TEST deserialized;
    deserialized.deserialize(buffer, static_cast<uint16_t>(buffer_size));

    CHECK (original.get_file_id() == deserialized.get_file_id());
    CHECK (original.get_file_size() == deserialized.get_file_size());
    CHECK (original.get_observed_bytes() == deserialized.get_observed_bytes());
    CHECK (original.get_file_direction() == deserialized.get_file_direction());
    CHECK (original.get_file_name() == deserialized.get_file_name());
    CHECK (original.get_url() == deserialized.get_url());

    delete[] buffer;
}

TEST_CASE ("set_url caps oversized url", "[file_info]")
{
    FI_TEST info;
    const std::string big(FILE_URL_CAP + 5000, 'a');
    info.set_url(big.c_str(), static_cast<uint32_t>(big.size()));

    CHECK (info.get_url().size() == FILE_URL_CAP);
    CHECK (info.get_url() == big.substr(0, FILE_URL_CAP));
}

TEST_CASE ("set_url keeps short url intact", "[file_info]")
{
    FI_TEST info;
    info.set_url("https://example.org/a.pdf", 25);
    CHECK (info.get_url() == std::string("https://example.org/a.pdf"));
}

TEST_CASE ("set_weak_url caps oversized url", "[file_info]")
{
    FI_TEST info;
    const std::string big(FILE_URL_CAP + 100, 'b');
    info.set_weak_url(big.c_str(), static_cast<uint32_t>(big.size()));
    CHECK (info.get_url().size() == FILE_URL_CAP);
}

TEST_CASE ("set_file_name caps oversized name", "[file_info]")
{
    FI_TEST info;
    const std::string big(FILE_NAME_CAP + 5000, 'c');
    info.set_file_name(big.c_str(), static_cast<uint32_t>(big.size()));

    CHECK (info.get_file_name().size() == FILE_NAME_CAP);
    CHECK (info.get_file_name() == big.substr(0, FILE_NAME_CAP));
    CHECK (true == info.is_file_name_set());
}

TEST_CASE ("set_file_name keeps short name intact", "[file_info]")
{
    FI_TEST info;
    info.set_file_name("report.pdf", 10);
    CHECK (info.get_file_name() == std::string("report.pdf"));
}

TEST_CASE ("set_weak_file_name caps oversized name", "[file_info]")
{
    FI_TEST info;
    const std::string big(FILE_NAME_CAP + 100, 'd');
    info.set_weak_file_name(big.c_str(), static_cast<uint32_t>(big.size()));
    CHECK (info.get_file_name().size() == FILE_NAME_CAP);
}

TEST_CASE ("set_host caps oversized host", "[file_info]")
{
    FI_TEST info;
    const std::string big(FILE_HOST_CAP + 5000, 'e');
    info.set_host(big.c_str(), static_cast<uint32_t>(big.size()));

    CHECK (info.get_host_name().size() == FILE_HOST_CAP);
    CHECK (info.get_host_name() == big.substr(0, FILE_HOST_CAP));
}

TEST_CASE ("set_host keeps short host intact", "[file_info]")
{
    FI_TEST info;
    info.set_host("example.org", 11);
    CHECK (info.get_host_name() == std::string("example.org"));
}

TEST_CASE ("deserialize caps peer-supplied oversized url", "[file_info]")
{
    const uint32_t big_len = FILE_URL_CAP + 2000;
    std::vector<char> buf;
    auto put_bytes = [&](const void* p, size_t n) {
        const char* c = static_cast<const char*>(p);
        buf.insert(buf.end(), c, c + n);
    };
    auto put_zero = [&](size_t n) { buf.insert(buf.end(), n, '\0'); };
    auto put_bool = [&](bool b) { char v = b ? 1 : 0; put_bytes(&v, 1); };

    put_bool(false);                       // is_sha256_set
    put_zero(sizeof(FileVerdict));         // verdict
    put_zero(sizeof(uint64_t));            // file_size
    put_zero(sizeof(FileDirection));       // direction
    put_zero(sizeof(uint64_t));            // file_id
    put_zero(sizeof(uint32_t));            // file_type_id
    put_zero(sizeof(FileCaptureState));    // file_state.capture_state
    put_zero(sizeof(FileSigState));        // file_state.sig_state
    put_zero(sizeof(uint32_t));            // policy_id
    put_bool(false);                       // file_name is_set
    put_bool(true);                        // url is_set
    put_bytes(&big_len, sizeof(big_len));  // url length (oversized)
    buf.insert(buf.end(), big_len, 'z');   // url payload present in-buffer
    put_bool(false);                       // host is_set
    put_bool(false);                       // file_type_enabled
    put_bool(false);                       // file_signature_enabled
    put_bool(false);                       // file_capture_enabled
    put_bool(false);                       // is_partial

    FI_TEST info;
    info.deserialize(buf.data(), static_cast<uint16_t>(buf.size()));

    CHECK (info.get_url().size() == FILE_URL_CAP);
}

TEST_CASE ("deserialize rejects string running past buffer_len", "[file_info]")
{
    FI_TEST original;
    original.set_url("https://example.org/resource.bin", 32);

    constexpr size_t observed_bytes_serialized_size = sizeof(uint64_t);
    size_t full = original.get_serialized_size();
    std::vector<char> buf(full);
    original.serialize(buf.data(), static_cast<uint16_t>(full));

    // Declare fewer bytes than were serialized so the url payload no longer
    // fits; deserialize must bail out cleanly, leaving url empty, not read on.
    FI_TEST info;
    info.deserialize(buf.data(),
        static_cast<uint16_t>(full - observed_bytes_serialized_size - 10));

    CHECK (info.get_url().empty());
}

TEST_CASE ("deserialize rejects sha256 running past buffer_len", "[file_info]")
{
    // a lone is_sha256_set byte: the hash it announces is not on the wire
    std::vector<char> buf(sizeof(bool), char(1));

    FI_TEST info;
    info.deserialize(buf.data(), static_cast<uint16_t>(buf.size()));

    CHECK (nullptr == info.get_file_sig_sha256());
    CHECK (0 == info.get_file_size());
    CHECK (0 == info.get_file_id());
    CHECK (0 == info.get_policy_id());
}

TEST_CASE ("deserialize stops inside the fixed fields", "[file_info]")
{
    // is_sha256_set is clear, then the verdict runs one byte short
    std::vector<char> buf(sizeof(bool) + sizeof(FileVerdict) - 1);

    FI_TEST info;
    info.deserialize(buf.data(), static_cast<uint16_t>(buf.size()));

    CHECK (0 == info.get_file_size());
    CHECK (0 == info.get_policy_id());
    CHECK (info.get_url().empty());
}
#endif
