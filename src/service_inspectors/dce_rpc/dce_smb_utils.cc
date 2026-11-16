//--------------------------------------------------------------------------
// Copyright (C) 2016-2026 Cisco and/or its affiliates. All rights reserved.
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

// dce_smb_utils.cc author Maya Dagon <mdagon@cisco.com>
// based on work by Todd Wease

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "dce_smb_utils.h"

#include "detection/detection_engine.h"
#include "file_api/file_api.h"
#include "file_api/file_lib.h"
#include "hash/hash_key_operations.h"
#include "main/snort.h"
#include "packet_io/active.h"
#include "packet_io/packet_tracer.h"
#include "trace/trace_api.h"
#include "utils/util.h"

#include "dce_smb_module.h"

using namespace snort;

static uint8_t dce2_smb_delete_pdu[65535];

// File data detection re-scans the whole rebuilt PDU per write, so a chained
// WriteAndX message costs O(commands x payload).  Bound the detections per message.
static THREAD_LOCAL bool dce2_smb_in_writeandx = false;
static THREAD_LOCAL uint8_t dce2_smb_writeandx_detects = 0;

void DCE2_SmbResetWriteAndXDetect()
{ dce2_smb_writeandx_detects = 0; }


/********************************************************************
 * Private function prototypes
 ********************************************************************/
static void DCE2_SmbSetNewFileAPIFileTracker(DCE2_SmbSsnData* ssd);
static void DCE2_SmbResetFileChunks(DCE2_SmbFileTracker* ssd);
static void DCE2_SmbFinishFileAPI(DCE2_SmbSsnData*);
static void DCE2_SmbFinishFileBlockVerdict(DCE2_SmbSsnData* ssd);

/********************************************************************
 * Inline functions
 ********************************************************************/

static inline bool DCE2_SmbFileUpload(DCE2_SmbFileDirection dir)
{
    return dir == DCE2_SMB_FILE_DIRECTION__UPLOAD;
}

static inline bool DCE2_SmbFileDirUnknown(DCE2_SmbFileDirection dir)
{
    return dir == DCE2_SMB_FILE_DIRECTION__UNKNOWN;
}

/********************************************************************
 * Function:  DCE2_SmbIsTidIPC()
 *
 * Purpose: Checks to see if the TID passed in was to IPC or not.
 *
 * Arguments:
 *  DCE2_SmbSsnData * - pointer to session data
 *  const uint16_t    - the TID to check
 *
 * Returns:
 *  bool - True if TID is IPC, false if not or if TID not found.
 *
 ********************************************************************/
bool DCE2_SmbIsTidIPC(DCE2_SmbSsnData* ssd, const uint16_t tid)
{
    if ((ssd->tid != DCE2_SENTINEL)
        && ((ssd->tid & 0x0000ffff) == (int)tid))
    {
        if ((ssd->tid >> 16) == 0)
            return true;
    }
    else
    {
        // Preserve master behavior: DCE2_ListFind returned nullptr (-> 0) when the
        // tid was absent, so an unknown tid == 0 is reported as IPC.
        auto it = ssd->tids.find(tid);
        int check_tid = (it != ssd->tids.end()) ? it->second : 0;
        if (((check_tid & 0x0000ffff) == (int)tid) && ((check_tid >> 16) == 0))
            return true;
    }

    return false;
}

// Extract file name from data. Supports ASCII and UTF-16LE.
// Returns byte stream (ASCII or UTF-16LE with BOM)
char* DCE2_SmbGetFileName(const uint8_t* data, uint32_t data_len, bool unicode,
    uint16_t* file_name_len)
{
    const uint8_t inc = unicode ? 2 : 1;
    *file_name_len = 0;

    if (data_len < inc)
        return nullptr;

    const uint32_t max_len =  unicode ? data_len - 1 : data_len;
    // Move forward.  Don't know if the end of data is actually
    // the end of the string.
    uint32_t i;
    for (i = 0; i < max_len; i += inc)
    {
        uint16_t uchar = unicode ? extract_16bits(data + i) : data[i];
        if (uchar == 0)
            break;
    }

    char* fname = nullptr;
    const uint32_t real_len = i;

    if (unicode)
    {
        fname = (char*)snort_calloc(real_len + UTF_16_LE_BOM_LEN + 2);
        memcpy(fname, UTF_16_LE_BOM, UTF_16_LE_BOM_LEN);//Prepend with BOM
        memcpy(fname + UTF_16_LE_BOM_LEN, data, real_len);
        *file_name_len = real_len + UTF_16_LE_BOM_LEN;
    }
    else
    {
        fname = (char*)snort_alloc(real_len + 1);
        memcpy(fname, data, real_len);
        fname[real_len] = 0;
        *file_name_len = real_len;
    }

    return fname;
}

DCE2_Ret DCE2_SmbFindUid(DCE2_SmbSsnData* ssd, const uint16_t uid)
{
    if ((ssd->uid != DCE2_SENTINEL) && (ssd->uid == (int)uid))
        return DCE2_RET__SUCCESS;

    return ssd->uids.count(uid) ? DCE2_RET__SUCCESS : DCE2_RET__ERROR;
}

void DCE2_SmbInsertUid(DCE2_SmbSsnData* ssd, const uint16_t uid)
{
    if (ssd->uid == DCE2_SENTINEL)
    {
        ssd->uid = (int)uid;
    }
    else
    {
        ssd->uids.emplace(uid, uid);
    }
}

void DCE2_SmbRemoveUid(DCE2_SmbSsnData* ssd, const uint16_t uid)
{
    const DCE2_Policy policy = DCE2_SsnGetServerPolicy(&ssd->sd);

    if ((ssd->uid != DCE2_SENTINEL) && (ssd->uid == (int)uid))
        ssd->uid = DCE2_SENTINEL;
    else
        ssd->uids.erase(uid);

    switch (policy)
    {
    case DCE2_POLICY__WIN2000:
    case DCE2_POLICY__WIN2003:
    case DCE2_POLICY__WINXP:
    case DCE2_POLICY__WINVISTA:
    case DCE2_POLICY__WIN2008:
    case DCE2_POLICY__WIN7:
    case DCE2_POLICY__SAMBA:
    case DCE2_POLICY__SAMBA_3_0_37:
        // Removing uid invalidates any fid that was created with it
        if ((ssd->ftracker.fid_v1 != DCE2_SENTINEL) &&
            (ssd->ftracker.uid_v1 == uid))
        {
            DCE2_SmbRemoveFileTracker(ssd, &ssd->ftracker);
        }

        for (auto it = ssd->ftrackers.begin(); it != ssd->ftrackers.end(); )
        {
            DCE2_SmbFileTracker* ftracker = it->second;
            if (ftracker->uid_v1 == uid)
            {
                if (ssd->fapi_ftracker == ftracker)
                    DCE2_SmbFinishFileAPI(ssd);

                if (ssd->fb_ftracker == ftracker)
                    DCE2_SmbFinishFileBlockVerdict(ssd);

                DCE2_SmbRemoveFileTrackerFromRequestTrackers(ssd, ftracker);
                DCE2_SmbCleanFileTracker(ftracker);
                snort_free(ftracker);
                it = ssd->ftrackers.erase(it);
            }
            else
            {
                ++it;
            }
        }

        break;

    case DCE2_POLICY__SAMBA_3_0_20:
    case DCE2_POLICY__SAMBA_3_0_22:
        // Removing Uid used to create file doesn't invalidate it.
        break;

    default:
        assert(false);
        break;
    }
}

DCE2_SmbRequestTracker* DCE2_SmbNewRequestTracker(DCE2_SmbSsnData* ssd,
    const SmbNtHdr* smb_hdr)
{
    uint16_t pid = SmbPid(smb_hdr);
    uint16_t mid = SmbMid(smb_hdr);
    uint16_t uid = SmbUid(smb_hdr);
    uint16_t tid = SmbTid(smb_hdr);

    if (ssd == nullptr)
    {
        return nullptr;
    }

    if (ssd->outstanding_requests >= ssd->max_outstanding_requests)
    {
        dce_alert(GID_DCE2, DCE2_SMB_MAX_REQS_EXCEEDED, reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats),
            ssd->sd);
    }

    // A client must not reuse an outstanding MID. A duplicate is anomalous but
    // not fatal: alert and still track it (mirrors the legacy queue behavior)
    // so the request is inspected instead of silently dropped.
    if (((ssd->rtracker.mid != DCE2_SENTINEL) && (ssd->rtracker.mid == (int)mid))
        || (ssd->rtrackers_map.find(mid) != ssd->rtrackers_map.end()))
    {
        dce_alert(GID_DCE2, DCE2_SMB_REQS_SAME_MID, reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats),
            ssd->sd);
    }

    DCE2_SmbRequestTracker* rtracker = nullptr;
    if (ssd->rtracker.mid == DCE2_SENTINEL)
    {
        rtracker = &ssd->rtracker;
    }
    else
    {
        rtracker = (DCE2_SmbRequestTracker*)snort_calloc(sizeof(DCE2_SmbRequestTracker));
        ssd->rtrackers_map.insert({mid, rtracker});
    }

    rtracker->smb_com = SmbCom(smb_hdr);
    rtracker->uid = uid;
    rtracker->tid = tid;
    rtracker->pid = pid;
    rtracker->mid = (int)mid;
    rtracker->seq = ssd->next_rtracker_seq++;
    memset(&rtracker->ttracker, 0, sizeof(rtracker->ttracker));
    rtracker->ttracker.mem_owner = &ssd->tracker_extra_bytes;
    rtracker->ftracker = nullptr;
    rtracker->sequential_only = false;

    ssd->outstanding_requests++;
    if (ssd->outstanding_requests > dce2_smb_stats.smb_max_outstanding_requests)
        dce2_smb_stats.smb_max_outstanding_requests = ssd->outstanding_requests;

    return rtracker;
}

DCE2_SmbFileTracker* DCE2_SmbNewFileTracker(DCE2_SmbSsnData* ssd,
    const uint16_t uid, const uint16_t tid, const uint16_t fid)
{
    // Already have tracker for file API and not setting file data pointer
    // so don't create new file tracker.
    bool is_ipc = DCE2_SmbIsTidIPC(ssd, tid);
    if (!is_ipc && (ssd->fapi_ftracker != nullptr)
        && (DCE2_ScSmbFileDepth((dce2SmbProtoConf*)ssd->sd.config) == -1))
        return nullptr;

    DCE2_SmbFileTracker* ftracker = nullptr;
    if (ssd->ftracker.fid_v1 == DCE2_SENTINEL)
    {
        ftracker = &ssd->ftracker;
        if (DCE2_SmbInitFileTracker(ssd, ftracker, is_ipc, uid, tid, (int)fid) !=
            DCE2_RET__SUCCESS)
        {
            DCE2_SmbCleanFileTracker(ftracker);
            return nullptr;
        }
    }
    else
    {
        ftracker = (DCE2_SmbFileTracker*)snort_calloc(sizeof(DCE2_SmbFileTracker));

        if (ftracker == nullptr)
        {
            return nullptr;
        }

        if (DCE2_SmbInitFileTracker(ssd, ftracker, is_ipc, uid, tid, (int)fid) !=
            DCE2_RET__SUCCESS)
        {
            DCE2_SmbCleanFileTracker(ftracker);
            snort_free((void*)ftracker);
            return nullptr;
        }

        if (!ssd->ftrackers.emplace(fid, ftracker).second)
        {
            DCE2_SmbCleanSessionFileTracker(ssd, ftracker);
            return nullptr;
        }

        ftracker->seq = ssd->next_ftracker_seq++;
    }

    return ftracker;
}

DCE2_Ret DCE2_SmbInitFileTracker(DCE2_SmbSsnData* ssd,
    DCE2_SmbFileTracker* ftracker, const bool is_ipc, const uint16_t uid,
    const uint16_t tid, const int fid)
{
    if (ftracker == nullptr)
        return DCE2_RET__ERROR;

    ftracker->uid_v1 = uid;
    ftracker->tid_v1 = tid;
    ftracker->fid_v1 = fid;
    ftracker->is_ipc = is_ipc;
    ftracker->is_smb2 = false;
    ftracker->extra_owner = &ssd->tracker_extra_bytes;
    ftracker->file_name = nullptr;
    ftracker->file_name_size = 0;
    ftracker->file_name_unicode = false;
    ftracker->file_name_hash = 0;
    if (is_ipc)
    {
        DCE2_CoTracker* co_tracker = (DCE2_CoTracker*)snort_calloc(sizeof(DCE2_CoTracker));
        if (co_tracker == nullptr)
            return DCE2_RET__ERROR;
        DCE2_CoInitTracker(co_tracker);
        DCE2_CoConfigureTracker(co_tracker, &ssd->retained_co_seg_bytes,
            DCE2_CO_SEGMENTATION_RETAIN_LIMIT);
        ftracker->fp_co_tracker = co_tracker;
        DCE2_SmbChargeTracker(ftracker, sizeof(DCE2_CoTracker));
        ftracker->fp_byte_mode = false;
        ftracker->fp_used = false;
        ftracker->fp_writex_raw = nullptr;
    }
    else
    {
        ftracker->ff_file_size = 0;
        ftracker->ff_file_offset = 0;
        ftracker->ff_bytes_processed = 0;
        ftracker->ff_file_direction = DCE2_SMB_FILE_DIRECTION__UNKNOWN;
        ftracker->ff_file_chunks = nullptr;
        ftracker->ff_bytes_queued = 0;
        if ((ssd->fapi_ftracker == nullptr) && (ssd->max_file_depth != -1))
        {
            ssd->fapi_ftracker = ftracker;
        }
    }

    return DCE2_RET__SUCCESS;
}

DCE2_SmbFileTracker* DCE2_SmbFindFileTracker(DCE2_SmbSsnData* ssd,
    const uint16_t uid, const uint16_t tid, const uint16_t fid)
{
    DCE2_SmbFileTracker* ftracker;
    if ((ssd->ftracker.fid_v1 != DCE2_SENTINEL) && (ssd->ftracker.fid_v1 == (int)fid))
    {
        ftracker = &ssd->ftracker;
    }
    else
    {
        auto it = ssd->ftrackers.find(fid);
        ftracker = (it != ssd->ftrackers.end()) ? it->second : nullptr;
        if (ftracker != nullptr)
            ftracker->seq = ssd->next_ftracker_seq++;
    }

    if (ftracker == nullptr)
    {
        return nullptr;
    }

    // Note IPC Tid has already been validated in initial processing
    const DCE2_Policy policy = DCE2_SsnGetServerPolicy(&ssd->sd);
    switch (policy)
    {
    case DCE2_POLICY__SAMBA:
    case DCE2_POLICY__SAMBA_3_0_37:
        // Only Uid used to open file can be used to make a request
        if (ftracker->uid_v1 != uid)
        {
            return nullptr;
        }

        break;

    case DCE2_POLICY__WIN2000:
    case DCE2_POLICY__SAMBA_3_0_20:
    case DCE2_POLICY__SAMBA_3_0_22:
        // Any valid Uid can be used to make a request to a file ...
        // except for Windows 2000 on the first use.
        if ((policy != DCE2_POLICY__WIN2000) || (ftracker->is_ipc && ftracker->fp_used))
        {
            // Check that the Uid exists
            if (DCE2_SmbFindUid(ssd, uid) != DCE2_RET__SUCCESS)
            {
                return nullptr;
            }

            break;
        }
    // fallthrough

    case DCE2_POLICY__WIN2003:
    case DCE2_POLICY__WINXP:
    case DCE2_POLICY__WINVISTA:
    case DCE2_POLICY__WIN2008:
    case DCE2_POLICY__WIN7:
        // Both Uid and Tid used to create file must be used to make a request
        if ((ftracker->uid_v1 != uid) || (ftracker->tid_v1 != tid))
        {
            return nullptr;
        }

        break;

    default:
        assert(false);
        break;
    }

    return ftracker;
}

DCE2_SmbFileTracker* DCE2_SmbGetFileTracker(DCE2_SmbSsnData* ssd,
    const uint16_t fid)
{
    DCE2_SmbFileTracker* ftracker = ssd->cur_rtracker->ftracker;

    if (ftracker == nullptr)
    {
        // Write could've been chained to an OpenAndX or NtCreateAndX so a
        // temporary file tracker would've been created until we get the
        // response with the Fid returned from the OpenAndX / NtCreateAndX
        ftracker = DCE2_SmbGetTmpFileTracker(ssd->cur_rtracker);
        if (ftracker == nullptr)
        {
            // Otherwise find it with the passed in Fid
            ftracker = DCE2_SmbFindFileTracker(ssd, ssd->cur_rtracker->uid,
                ssd->cur_rtracker->tid, fid);
        }
    }

    return ftracker;
}

DCE2_SmbFileTracker* DCE2_SmbGetTmpFileTracker(DCE2_SmbRequestTracker* rtracker)
{
    if (!DCE2_QueueIsEmpty(rtracker->ft_queue))
        return (DCE2_SmbFileTracker*)DCE2_QueueLast(rtracker->ft_queue);
    return nullptr;
}

void DCE2_SmbRemoveFileTracker(DCE2_SmbSsnData* ssd, DCE2_SmbFileTracker* ftracker)
{
    if (ftracker == nullptr)
        return;

    if (ssd->fapi_ftracker == ftracker)
        DCE2_SmbFinishFileAPI(ssd);

    if (ssd->fb_ftracker == ftracker)
        DCE2_SmbFinishFileBlockVerdict(ssd);

    DCE2_SmbRemoveFileTrackerFromRequestTrackers(ssd, ftracker);

    if (ftracker == &ssd->ftracker)
    {
        DCE2_SmbCleanFileTracker(&ssd->ftracker);
    }
    else
    {
        // Only free when the map actually owns this exact tracker. A tracker
        // resolved via DCE2_SmbGetTmpFileTracker is owned by rtracker->ft_queue
        // (not the map); freeing it here would double-free at queue teardown.
        auto it = ssd->ftrackers.find((uint16_t)ftracker->fid_v1);
        if (it != ssd->ftrackers.end() && it->second == ftracker)
        {
            ssd->ftrackers.erase(it);
            DCE2_SmbCleanFileTracker(ftracker);
            snort_free((void*)ftracker);
        }
    }
}

void DCE2_SmbCleanFileTracker(DCE2_SmbFileTracker* ftracker)
{
    if (ftracker == nullptr)
        return;

    ftracker->fid_v1 = DCE2_SENTINEL;
    if (ftracker->file_name != nullptr)
    {
        DCE2_SmbReleaseTracker(ftracker, ftracker->file_name_size);
        snort_free((void*)ftracker->file_name);
        ftracker->file_name = nullptr;
        ftracker->file_name_size = 0;
        ftracker->file_name_hash = 0;
    }
    ftracker->file_name_unicode = false;

    if (ftracker->is_ipc)
    {
        ftracker->fp_used = false;
        ftracker->fp_byte_mode = false;

        if (ftracker->fp_writex_raw != nullptr)
        {
            if (ftracker->fp_writex_raw->retained_writex_owner != nullptr)
                *ftracker->fp_writex_raw->retained_writex_owner -=
                    DCE2_BufferSize(ftracker->fp_writex_raw->buf);
            DCE2_BufferDestroy(ftracker->fp_writex_raw->buf);
            snort_free((void*)ftracker->fp_writex_raw);
            ftracker->fp_writex_raw = nullptr;
        }

        if (ftracker->fp_co_tracker != nullptr)
        {
            DCE2_SmbReleaseTracker(ftracker, sizeof(DCE2_CoTracker));
            DCE2_CoCleanTracker(ftracker->fp_co_tracker);
            snort_free((void*)ftracker->fp_co_tracker);
            ftracker->fp_co_tracker = nullptr;
        }
    }
    else
    {
        ftracker->ff_file_size = 0;
        ftracker->ff_file_offset = 0;
        ftracker->ff_bytes_processed = 0;
        ftracker->ff_file_direction = DCE2_SMB_FILE_DIRECTION__UNKNOWN;
        ftracker->ff_bytes_queued = 0;
        ftracker->ff_sequential_only = false;
        if (ftracker->ff_file_chunks != nullptr)
        {
            DCE2_ListDestroy(ftracker->ff_file_chunks);
            ftracker->ff_file_chunks = nullptr;
        }
    }
}

void DCE2_SmbFileTrackerDataFree(void* data)
{
    DCE2_SmbFileTracker* ftracker = (DCE2_SmbFileTracker*)data;

    if (ftracker == nullptr)
        return;

    DCE2_SmbCleanFileTracker(ftracker);
    snort_free((void*)ftracker);
}

/********************************************************************
 *
 * Remove file tracker and associated pointers in session
 *
 ********************************************************************/
void DCE2_SmbCleanSessionFileTracker(DCE2_SmbSsnData* ssd, DCE2_SmbFileTracker* ftracker)
{
    DCE2_SmbCleanFileTracker(ftracker);
    snort_free((void*)ftracker);
    if (ssd->fapi_ftracker == ftracker)
        ssd->fapi_ftracker = nullptr;
}

void DCE2_SmbCleanTransactionTracker(DCE2_SmbTransactionTracker* ttracker)
{
    if (ttracker == nullptr)
    {
        return;
    }

    DCE2_SmbFreeTransBuffer(ttracker, ttracker->dbuf);
    DCE2_SmbFreeTransBuffer(ttracker, ttracker->pbuf);

    memset(ttracker, 0, sizeof(*ttracker));
}

void DCE2_SmbFreeRequestTrackerFileName(DCE2_SmbRequestTracker* rtracker)
{
    if (rtracker == nullptr)
        return;

    DCE2_SmbReleaseRequestName(rtracker);

    if (rtracker->file_name != nullptr)
    {
        snort_free((void*)rtracker->file_name);
        rtracker->file_name = nullptr;
    }

    rtracker->file_name_size = 0;
    rtracker->file_name_unicode = false;
}

void DCE2_SmbCleanRequestTracker(DCE2_SmbRequestTracker* rtracker)
{
    if (rtracker == nullptr)
    {
        return;
    }

    if (rtracker->mid == DCE2_SENTINEL)
    {
        return;
    }

    rtracker->mid = DCE2_SENTINEL;
    rtracker->ftracker = nullptr;
    rtracker->sequential_only = false;

    // before clearing the transaction tracker, which holds the name's owner
    DCE2_SmbFreeRequestTrackerFileName(rtracker);

    DCE2_SmbCleanTransactionTracker(&rtracker->ttracker);

    DCE2_QueueDestroy(rtracker->ft_queue);
    rtracker->ft_queue = nullptr;
}

void DCE2_SmbRemoveRequestTracker(DCE2_SmbSsnData* ssd,
    DCE2_SmbRequestTracker* rtracker)
{
    if ((ssd == nullptr) || (rtracker == nullptr))
    {
        return;
    }

    if (rtracker == &ssd->rtracker)
    {
        DCE2_SmbCleanRequestTracker(&ssd->rtracker);
        ssd->outstanding_requests--;
        return;
    }

    // Duplicate MIDs may coexist, so match the exact tracker among equal keys
    // before erasing to avoid freeing a different request's tracker.
    auto range = ssd->rtrackers_map.equal_range((uint16_t)rtracker->mid);
    for (auto it = range.first; it != range.second; ++it)
    {
        if (it->second == rtracker)
        {
            DCE2_SmbRequestTrackerDataFree(rtracker);
            ssd->rtrackers_map.erase(it);
            ssd->outstanding_requests--;
            break;
        }
    }
}

void DCE2_SmbRemoveFileTrackerFromRequestTrackers(DCE2_SmbSsnData* ssd,
    const DCE2_SmbFileTracker* ftracker)
{
    if (ftracker == nullptr)
        return;

    // NULL out file trackers of any outstanding requests
    // that reference this file tracker
    if (ssd->rtracker.ftracker == ftracker)
        ssd->rtracker.ftracker = nullptr;

    if ((ssd->cur_rtracker != nullptr) && (ssd->cur_rtracker->ftracker == ftracker))
        ssd->cur_rtracker->ftracker = nullptr;

    for (const auto& entry : ssd->rtrackers_map)
    {
        if (entry.second->ftracker == ftracker)
            entry.second->ftracker = nullptr;
    }
}

DCE2_SmbFileTracker* DCE2_SmbDequeueTmpFileTracker(DCE2_SmbSsnData* ssd,
    DCE2_SmbRequestTracker* rtracker, const uint16_t fid)
{
    DCE2_SmbFileTracker* ftracker = (DCE2_SmbFileTracker*)DCE2_QueueDequeue(rtracker->ft_queue);

    if (ftracker == nullptr)
    {
        return nullptr;
    }

    if (rtracker->ftracker == ftracker)
        rtracker->ftracker = nullptr;

    if (ssd->fb_ftracker == ftracker)
        ssd->fb_ftracker = nullptr;

    if (ssd->ftracker.fid_v1 == DCE2_SENTINEL)
    {
        memcpy(&ssd->ftracker, ftracker, sizeof(DCE2_SmbFileTracker));
        snort_free((void*)ftracker);
        if (ssd->fapi_ftracker == ftracker)
            ssd->fapi_ftracker = &ssd->ftracker;
        ftracker = &ssd->ftracker;
    }
    else
    {
        if (!ssd->ftrackers.emplace(fid, ftracker).second)
        {
            DCE2_SmbCleanSessionFileTracker(ssd, ftracker);
            return nullptr;
        }

        ftracker->seq = ssd->next_ftracker_seq++;
    }

    // Other values were initialized when queuing.
    ftracker->fid_v1 = (int)fid;

    return ftracker;
}

void DCE2_SmbRequestTrackerDataFree(void* data)
{
    DCE2_SmbRequestTracker* rtracker = (DCE2_SmbRequestTracker*)data;

    if (rtracker == nullptr)
        return;

    DCE2_SmbCleanRequestTracker(rtracker);
    snort_free((void*)rtracker);
}

DCE2_Ret DCE2_SmbFindTid(DCE2_SmbSsnData* ssd, const uint16_t tid)
{
    if ((ssd->tid != DCE2_SENTINEL) && ((ssd->tid & 0x0000ffff) == (int)tid))
        return DCE2_RET__SUCCESS;

    return ssd->tids.count(tid) ? DCE2_RET__SUCCESS : DCE2_RET__ERROR;
}

void DCE2_SmbRemoveTid(DCE2_SmbSsnData* ssd, const uint16_t tid)
{
    if ((ssd->tid != DCE2_SENTINEL) && ((ssd->tid & 0x0000ffff) == (int)tid))
        ssd->tid = DCE2_SENTINEL;
    else
        ssd->tids.erase(tid);

    // Removing Tid invalidates files created with it
    if ((ssd->ftracker.fid_v1 != DCE2_SENTINEL)
        && (ssd->ftracker.tid_v1 == tid))
    {
        DCE2_SmbRemoveFileTracker(ssd, &ssd->ftracker);
    }

    for (auto it = ssd->ftrackers.begin(); it != ssd->ftrackers.end(); )
    {
        DCE2_SmbFileTracker* ftracker = it->second;
        if (ftracker->tid_v1 == (int)tid)
        {
            if (ssd->fapi_ftracker == ftracker)
                DCE2_SmbFinishFileAPI(ssd);

            if (ssd->fb_ftracker == ftracker)
                DCE2_SmbFinishFileBlockVerdict(ssd);

            DCE2_SmbRemoveFileTrackerFromRequestTrackers(ssd, ftracker);
            DCE2_SmbCleanFileTracker(ftracker);
            snort_free(ftracker);
            it = ssd->ftrackers.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void DCE2_SmbInsertTid(DCE2_SmbSsnData* ssd,
    const uint16_t tid, const bool is_ipc)
{
    if ( !is_ipc and
        ssd->max_file_depth == -1 and DCE2_ScSmbFileDepth((dce2SmbProtoConf*)ssd->sd.config) == -1 )
    {
        SMB_DEBUG(dce_smb_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL,
            DetectionEngine::get_current_packet(), "Not inserting TID (%hu) "
            "because it's not IPC and not inspecting normal file data.\n", tid);
        return;
    }

    int insert_tid = (int)tid;
    // Set a bit so as to distinguish between IPC and non-IPC TIDs
    if (!is_ipc)
        insert_tid |= (1 << 16);

    if (ssd->tid == DCE2_SENTINEL)
    {
        ssd->tid = insert_tid;
    }
    else
    {
        ssd->tids.emplace(tid, insert_tid);
    }
}

/********************************************************************
 * Function: DCE2_SmbInvalidShareCheck()
 *
 * Purpose:
 *  Checks the share reported in a TreeConnect or TreeConnectAndX
 *  against the invalid share list configured in the dcerpc2
 *  configuration in snort.conf.
 *
 * Arguments:
 *  DCE2_SmbSsnData * - SMB session data structure
 *  SmbNtHdr *        - pointer to the SMB header structure
 *  uint8_t *         - current pointer to the share to check
 *  uint32_t          - the remaining length
 *
 * Returns: None
 *  Alerts if there is an invalid share match.
 *
 ********************************************************************/
void DCE2_SmbInvalidShareCheck(DCE2_SmbSsnData* ssd,
    const SmbNtHdr* smb_hdr, const uint8_t* nb_ptr, uint32_t nb_len)
{
    DCE2_List* share_list = DCE2_ScSmbInvalidShares((dce2SmbProtoConf*)ssd->sd.config);
    if (share_list == nullptr)
        return;

    const dce2SmbShare* smb_share;
    for (smb_share = (dce2SmbShare*)DCE2_ListFirst(share_list);
        smb_share != nullptr;
        smb_share = (dce2SmbShare*)DCE2_ListNext(share_list))
    {
        unsigned int i;
        const char* share_str;
        unsigned int share_str_len;

        if (SmbUnicode(smb_hdr))
        {
            share_str = smb_share->unicode_str;
            share_str_len = smb_share->unicode_str_len;
        }
        else
        {
            share_str = smb_share->ascii_str;
            share_str_len = smb_share->ascii_str_len;
        }

        /* Make sure we have enough data */
        if (nb_len < share_str_len)
            continue;

        /* Test for share match */
        for (i = 0; i < share_str_len; i++)
        {
            /* All share strings should have been converted to upper case and
             * should include null terminating bytes */
            if ((nb_ptr[i] != share_str[i]) && (nb_ptr[i] != tolower((int)share_str[i])))
                break;
        }

        if (i == share_str_len)
        {
            /* Should only match one share since no duplicate shares in list */
            dce_alert(GID_DCE2, DCE2_SMB_INVALID_SHARE, reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats),
                ssd->sd);
            break;
        }
    }
}

void DCE2_SmbQueueTmpFileTracker(DCE2_SmbSsnData* ssd,
    DCE2_SmbRequestTracker* rtracker, const uint16_t uid, const uint16_t tid)
{
    DCE2_SmbFileTracker* ftracker = (DCE2_SmbFileTracker*)
        snort_calloc(sizeof(DCE2_SmbFileTracker));

    if (ftracker == nullptr)
    {
        return;
    }

    bool is_ipc = DCE2_SmbIsTidIPC(ssd, tid);
    if (DCE2_SmbInitFileTracker(ssd, ftracker, is_ipc, uid, tid, DCE2_SENTINEL) !=
        DCE2_RET__SUCCESS)
    {
        DCE2_SmbCleanFileTracker(ftracker);
        snort_free((void*)ftracker);
        return;
    }

    if (!is_ipc && (ssd->fapi_ftracker == ftracker))
        ssd->fapi_ftracker = nullptr;

    if (rtracker->ft_queue == nullptr)
    {
        rtracker->ft_queue = DCE2_QueueNew(DCE2_SmbFileTrackerDataFree);
        if (rtracker->ft_queue == nullptr)
        {
            DCE2_SmbCleanSessionFileTracker(ssd, ftracker);
            return;
        }
    }

    if (DCE2_QueueEnqueue(rtracker->ft_queue, (void*)ftracker) != DCE2_RET__SUCCESS)
    {
        DCE2_SmbCleanSessionFileTracker(ssd, ftracker);
        return;
    }
}

DCE2_Ret DCE2_SmbProcessRequestData(DCE2_SmbSsnData* ssd,
    const uint16_t fid, const uint8_t* data_ptr, uint32_t data_len, uint64_t offset)
{
    DCE2_SmbFileTracker* ftracker = DCE2_SmbGetFileTracker(ssd, fid);

    if (ftracker == nullptr)
        return DCE2_RET__ERROR;

    // Set this in case of chained commands or reassembled packet
    ssd->cur_rtracker->ftracker = ftracker;

    if (ftracker->is_ipc)
    {
        // Maximum possible fragment length is 16 bit
        if (data_len > UINT16_MAX)
            data_len = UINT16_MAX;

        DCE2_CoProcess(&ssd->sd, ftracker->fp_co_tracker, data_ptr, (uint16_t)data_len);

        if (!ftracker->fp_used)
            ftracker->fp_used = true;
    }
    else
    {
        ftracker->ff_file_offset = offset;
        DCE2_SmbProcessFileData(ssd, ftracker, data_ptr, data_len, true);
    }

    return DCE2_RET__SUCCESS;
}

// Chained WriteAndX only; marks the path so DCE2_SmbProcessFileData bounds the
// detections.  Other DCE2_SmbProcessRequestData callers are unaffected.
DCE2_Ret DCE2_SmbProcessRequestDataWriteAndX(DCE2_SmbSsnData* ssd,
    const uint16_t fid, const uint8_t* data_ptr, uint32_t data_len, uint64_t offset)
{
    dce2_smb_in_writeandx = true;
    DCE2_Ret status = DCE2_SmbProcessRequestData(ssd, fid, data_ptr, data_len, offset);
    dce2_smb_in_writeandx = false;

    return status;
}

DCE2_Ret DCE2_SmbProcessResponseData(DCE2_SmbSsnData* ssd,
    const uint8_t* data_ptr, uint32_t data_len)
{
    DCE2_SmbFileTracker* ftracker = ssd->cur_rtracker->ftracker;

    if (ftracker == nullptr)
        return DCE2_RET__ERROR;

    if (ftracker->is_ipc)
    {
        // Maximum possible fragment length is 16 bit
        if (data_len > UINT16_MAX)
            data_len = UINT16_MAX;
        if (ftracker->fp_co_tracker)
            DCE2_CoProcess(&ssd->sd, ftracker->fp_co_tracker, data_ptr, (uint16_t)data_len);
    }
    else
    {
        ftracker->ff_file_offset = ssd->cur_rtracker->file_offset;
        DCE2_SmbProcessFileData(ssd, ftracker, data_ptr, data_len, false);
    }

    return DCE2_RET__SUCCESS;
}

static inline uint16_t SmbHtons(const uint16_t* ptr)
{
    return alignedNtohs(ptr);
}

/********************************************************************
 * Function: DCE2_SmbInitRdata()
 *
 * Purpose:
 *  Initializes the reassembled packet structure for an SMB
 *  reassembled packet.  Uses WriteAndX and ReadAndX.
 *  TODO Use command that was used when reassembly occurred.
 *  One issue with this is that multiple different write/read
 *  commands can be used to write/read the full DCE/RPC
 *  request/response.
 *
 * Arguments:
 *  uint8_t * - pointer to the start of the NetBIOS header where
 *              data initialization should start.
 *  int dir   - FLAG_FROM_CLIENT or FLAG_FROM_SERVER
 *
 * Returns: None
 *
 ********************************************************************/
void DCE2_SmbInitRdata(uint8_t* nb_ptr, int dir)
{
    NbssHdr* nb_hdr = reinterpret_cast<NbssHdr*>(nb_ptr);
    SmbNtHdr* smb_hdr = reinterpret_cast<SmbNtHdr*>(reinterpret_cast<uint8_t*>(nb_hdr) + sizeof(NbssHdr));

    nb_hdr->type = NBSS_SESSION_TYPE__MESSAGE;
    memcpy((void*)smb_hdr->smb_idf, (void*)"\xffSMB", sizeof(smb_hdr->smb_idf));

    if (dir == PKT_FROM_CLIENT)
    {
        SmbWriteAndXReq* writex =
            reinterpret_cast<SmbWriteAndXReq*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(SmbNtHdr));
        uint16_t offset = sizeof(SmbNtHdr) + sizeof(SmbWriteAndXReq);

        smb_hdr->smb_com = SMB_COM_WRITE_ANDX;
        smb_hdr->smb_flg = 0x00;

        writex->smb_wct = 12;
        writex->smb_com2 = SMB_COM_NO_ANDX_COMMAND;
        writex->smb_doff = SmbHtons(&offset);
    }
    else
    {
        SmbReadAndXResp* readx =
            reinterpret_cast<SmbReadAndXResp*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(SmbNtHdr));
        uint16_t offset = sizeof(SmbNtHdr) + sizeof(SmbReadAndXResp);

        smb_hdr->smb_com = SMB_COM_READ_ANDX;
        smb_hdr->smb_flg = 0x80;

        readx->smb_wct = 12;
        readx->smb_com2 = SMB_COM_NO_ANDX_COMMAND;
        readx->smb_doff = SmbHtons(&offset);
    }
}

/********************************************************************
 * Function: DCE2_SmbSetRdata()
 *
 * Purpose:
 *  When a reassembled packet is needed this function is called to
 *  fill in appropriate fields to make the reassembled packet look
 *  correct from an SMB standpoint.
 *
 * Arguments:
 *  DCE2_SmbSsnData * - the session data structure.
 *  uint8_t * - pointer to the start of the NetBIOS header where
 *              data initialization should start.
 *  uint16_t  - the length of the connection-oriented DCE/RPC data.
 *
 * Returns: None
 *
 ********************************************************************/
void DCE2_SmbSetRdata(DCE2_SmbSsnData* ssd, uint8_t* nb_ptr, uint16_t co_len)
{
    NbssHdr* nb_hdr = reinterpret_cast<NbssHdr*>(nb_ptr);
    SmbNtHdr* smb_hdr = reinterpret_cast<SmbNtHdr*>(reinterpret_cast<uint8_t*>(nb_hdr) + sizeof(NbssHdr));
    uint16_t uid = (ssd->cur_rtracker == nullptr) ? 0 : ssd->cur_rtracker->uid;
    uint16_t tid = (ssd->cur_rtracker == nullptr) ? 0 : ssd->cur_rtracker->tid;
    DCE2_SmbFileTracker* ftracker = (ssd->cur_rtracker == nullptr) ? nullptr :
        ssd->cur_rtracker->ftracker;

    smb_hdr->smb_uid = SmbHtons((const uint16_t*)&uid);
    smb_hdr->smb_tid = SmbHtons((const uint16_t*)&tid);

    if ( DetectionEngine::get_current_packet()->is_from_client() )
    {
        SmbWriteAndXReq* writex =
            reinterpret_cast<SmbWriteAndXReq*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(SmbNtHdr));
        uint32_t nb_len = sizeof(SmbNtHdr) + sizeof(SmbWriteAndXReq) + co_len;

        /* The data will get truncated anyway since we can only fit
         * 64K in the reassembly buffer */
        if (nb_len > UINT16_MAX)
            nb_len = UINT16_MAX;

        nb_hdr->length = htons((uint16_t)nb_len);

        if ((ftracker != nullptr) && (ftracker->fid_v1 > 0))
        {
            uint16_t fid = (uint16_t)ftracker->fid_v1;
            writex->smb_fid = SmbHtons(&fid);
        }
        else
        {
            writex->smb_fid = 0;
        }

        writex->smb_countleft = SmbHtons(&co_len);
        writex->smb_dsize = SmbHtons(&co_len);
        writex->smb_bcc = SmbHtons(&co_len);
    }
    else
    {
        SmbReadAndXResp* readx =
            reinterpret_cast<SmbReadAndXResp*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(SmbNtHdr));
        uint32_t nb_len = sizeof(SmbNtHdr) + sizeof(SmbReadAndXResp) + co_len;

        /* The data will get truncated anyway since we can only fit
         * 64K in the reassembly buffer */
        if (nb_len > UINT16_MAX)
            nb_len = UINT16_MAX;

        nb_hdr->length = htons((uint16_t)nb_len);

        readx->smb_remaining = SmbHtons(&co_len);
        readx->smb_dsize = SmbHtons(&co_len);
        readx->smb_bcc = SmbHtons(&co_len);
    }
}

Packet* DCE2_SmbGetRpkt(DCE2_SmbSsnData* ssd,
    const uint8_t** data, uint32_t* data_len, DCE2_RpktType rtype)
{
    if ((ssd == nullptr) || (data == nullptr) || (*data == nullptr)
        || (data_len == nullptr) || (*data_len == 0))
        return nullptr;

    Packet* rpkt = DCE2_GetRpkt(DetectionEngine::get_current_packet(), rtype, *data, *data_len);

    if ( !rpkt )
        return nullptr;

    *data = rpkt->data;
    *data_len = rpkt->dsize;

    uint16_t header_len;
    switch (rtype)
    {
    case DCE2_RPKT_TYPE__SMB_TRANS:
        if (DCE2_SmbType() == SMB_TYPE__REQUEST)
            header_len = DCE2_MOCK_HDR_LEN__SMB_CLI;
        else
            header_len = DCE2_MOCK_HDR_LEN__SMB_SRV;
        DCE2_SmbSetRdata(ssd, const_cast<uint8_t*>(rpkt->data),
            (uint16_t)(rpkt->dsize - header_len));
        dce2_move(*data, *data_len, header_len);
        break;
    case DCE2_RPKT_TYPE__SMB_SEG:
    default:
        break;
    }

    return rpkt;
}

/********************************************************************
 * Function: DCE2_SmbHandleSegmentation()
 *
 * Wrapper around DCE2_HandleSegmentation() to allocate a new
 * buffer object if necessary.
 *
 * Arguments:
 *  DCE2_SmbBuffer **
 *      Pointer to pointer of buffer to add data to.  If null
 *      a new buffer will be allocated.
 *  uint8_t *
 *      Pointer to the current data cursor in packet.
 *  uint32_t
 *      Length of data to add to buffer.
 *  uint32_t
 *      The minimum allocation size so that small allocations
 *      aren't consistently done.
 *
 * Returns:
 *  DCE2_Ret
 *      DCE2_RET__ERROR if an error occurred.  Nothing can
 *          be trusted.
 *      DCE2_RET__SUCCESS if data was successfully added.
 *
 ********************************************************************/
DCE2_Ret DCE2_SmbHandleSegmentation(DCE2_Buffer** buf,
    const uint8_t* data_ptr, uint32_t add_len, uint32_t alloc_size)
{
    if (buf == nullptr)
    {
        return DCE2_RET__ERROR;
    }

    if (*buf == nullptr)
    {
        // Size the initial allocation to the data present (add_len). If that is
        // already >= 3/4 of alloc_size, allocate alloc_size up front; otherwise
        // start at add_len and let the buffer grow on demand.
        uint32_t initial_size = (add_len * 4 >= alloc_size * 3)
            ? alloc_size
            : add_len;
        *buf = DCE2_BufferNew(initial_size, 0);
    }

    // alloc_size is the known final size of this PDU and grows as the state
    // machine advances, so refresh the cap each call. It clamps geometric growth
    // so capacity never overshoots the PDU size.
    (*buf)->max_size = alloc_size;

    DCE2_Ret status = DCE2_BufferAddData(*buf, data_ptr, add_len,
        DCE2_BufferLength(*buf), DCE2_BUFFER_MIN_ADD_FLAG__GEOMETRIC);

    return status;
}

/********************************************************************
 * Function: DCE2_SmbIsSegBuffer()
 *
 * Purpose:
 *  Determines whether the pointer passed in lies within one of the
 *  segmentation buffers or not.
 *
 * Arguments:
 *  DCE2_SmbSsnData *
 *      Pointer to SMB session data.
 *
 * Returns:
 *  bool  -  True is the pointer lies within one of the segmentation
 *           buffers.
 *           False if it doesn't.
 *
 ********************************************************************/
bool DCE2_SmbIsSegBuffer(DCE2_SmbSsnData* ssd, const uint8_t* ptr)
{
    DCE2_Buffer* seg_buf;

    if ( DetectionEngine::get_current_packet()->is_from_server() )
        seg_buf = ssd->srv_seg;
    else
        seg_buf = ssd->cli_seg;

    if (DCE2_BufferIsEmpty(seg_buf))
        return false;

    /* See if we're looking at a segmentation buffer */
    if ((ptr < DCE2_BufferData(seg_buf)) ||
        (ptr > (DCE2_BufferData(seg_buf) + DCE2_BufferLength(seg_buf))))
    {
        return false;
    }

    return true;
}

/********************************************************************
 * Function: DCE2_SmbSegAlert()
 *
 * Purpose:
 *  To create a reassembled packet using the data in one of the
 *  segmentation buffers in order to generate an alert with the
 *  correct, or more complete data.
 *
 * Arguments:
 *  DCE2_SmbSsnData * - Pointer to SMB session data.
 *  rule_id -  rule id .
 *
 * Returns: None
 *
 ********************************************************************/
void DCE2_SmbSegAlert(DCE2_SmbSsnData* ssd, uint32_t rule_id)
{
    DCE2_Buffer* buf;

    if ( DetectionEngine::get_current_packet()->is_from_client() )
        buf = ssd->cli_seg;
    else
        buf = ssd->srv_seg;

    /* This should be called from the desegmentation code. */
    if (DCE2_BufferIsEmpty(buf))
        return;

    const uint8_t* data_ptr = DCE2_BufferData(buf);
    uint32_t data_len = DCE2_BufferLength(buf);

    const Packet* rpkt = DCE2_SmbGetRpkt(ssd, &data_ptr, &data_len, DCE2_RPKT_TYPE__SMB_SEG);
    if (rpkt == nullptr)
        return;

    dce_alert(GID_DCE2, rule_id, reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats), ssd->sd);
}

static void DCE2_SmbResetFileChunks(DCE2_SmbFileTracker* ftracker)
{
    if (ftracker == nullptr)
        return;

    DCE2_ListDestroy(ftracker->ff_file_chunks);
    ftracker->ff_file_chunks = nullptr;
    ftracker->ff_bytes_queued = 0;
}

void DCE2_SmbAbortFileAPI(DCE2_SmbSsnData* ssd)
{
    DCE2_SmbResetFileChunks(ssd->fapi_ftracker);
    ssd->fapi_ftracker = nullptr;
}

static FileContext* DCE2_get_main_file_context()
{
    FileFlows* file_flows = FileFlows::get_file_flows(DetectionEngine::get_current_packet()->flow);
    if (file_flows)
        return file_flows->get_current_file_context();
    else
        return nullptr;
}

FileVerdict DCE2_get_file_verdict()
{
    const FileContext* file = DCE2_get_main_file_context();
    if ( !file )
        return FILE_VERDICT_UNKNOWN;
    return file->verdict;
}

void DCE2_SmbInitDeletePdu()
{
    NbssHdr* nb_hdr = reinterpret_cast<NbssHdr*>(dce2_smb_delete_pdu);
    SmbNtHdr* smb_hdr = reinterpret_cast<SmbNtHdr*>(reinterpret_cast<uint8_t*>(nb_hdr) + sizeof(*nb_hdr));
    SmbDeleteReq* del_req = reinterpret_cast<SmbDeleteReq*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(*smb_hdr));
    uint8_t* del_req_fmt = reinterpret_cast<uint8_t*>(del_req) + sizeof(*del_req);
    uint16_t smb_flg2 = 0x4001;
    uint16_t search_attrs = 0x0006;

    memset(dce2_smb_delete_pdu, 0, sizeof(dce2_smb_delete_pdu));

    nb_hdr->type = 0;
    nb_hdr->flags = 0;

    memcpy((void*)smb_hdr->smb_idf, (void*)"\xffSMB", sizeof(smb_hdr->smb_idf));
    smb_hdr->smb_com = SMB_COM_DELETE;
    smb_hdr->smb_status.nt_status = 0;
    //smb_hdr->smb_flg = 0x18;
    smb_hdr->smb_flg = 0;
    smb_hdr->smb_flg2 = SmbHtons(&smb_flg2);
    smb_hdr->smb_tid = 0;   // needs to be set before injected
    smb_hdr->smb_pid = 777;
    smb_hdr->smb_uid = 0;   // needs to be set before injected
    smb_hdr->smb_mid = 777;

    del_req->smb_wct = 1;
    del_req->smb_search_attrs = SmbHtons(&search_attrs);
    *del_req_fmt = SMB_FMT__ASCII;
}

static uint32_t DCE2_SmbBuildDeletePdu(const DCE2_SmbFileTracker* ftracker)
{
    if (!ftracker || !ftracker->file_name)
        return 0;

    NbssHdr* nb_hdr = reinterpret_cast<NbssHdr*>(dce2_smb_delete_pdu);
    SmbNtHdr* smb_hdr = reinterpret_cast<SmbNtHdr*>(reinterpret_cast<uint8_t*>(nb_hdr) + sizeof(*nb_hdr));
    SmbDeleteReq* del_req = reinterpret_cast<SmbDeleteReq*>(reinterpret_cast<uint8_t*>(smb_hdr) + sizeof(*smb_hdr));
    char* del_filename = reinterpret_cast<char*>(reinterpret_cast<uint8_t*>(del_req) + sizeof(*del_req) + 1);
    const bool unicode = ftracker->file_name_unicode;
    const size_t stored_len = ftracker->file_name_size;
    if (unicode && stored_len < UTF_16_LE_BOM_LEN)
        return 0;

    // Stored Unicode names have a BOM and two-byte terminator; ASCII names
    // have no prefix and a one-byte terminator. Neither size includes its terminator.
    const char* source = ftracker->file_name + (unicode ? UTF_16_LE_BOM_LEN : 0);
    const size_t file_name_len = stored_len + (unicode ? 0 : 1);
    const size_t smb_len = sizeof(*smb_hdr) + sizeof(*del_req) + 1 + file_name_len;
    const size_t byte_count = 1 + file_name_len;
    if (smb_len > UINT16_MAX || byte_count > UINT16_MAX
        || sizeof(*nb_hdr) + smb_len > sizeof(dce2_smb_delete_pdu))
        return 0;

    uint16_t smb_flg2 = unicode ? 0xC001 : 0x4001;
    smb_hdr->smb_flg2 = SmbHtons(&smb_flg2);
    nb_hdr->length = htons(static_cast<uint16_t>(smb_len));
    const uint32_t len = sizeof(*nb_hdr) + smb_len;
    smb_hdr->smb_tid = SmbHtons(&ftracker->tid_v1);
    smb_hdr->smb_uid = SmbHtons(&ftracker->uid_v1);
    uint16_t smb_bcc = static_cast<uint16_t>(byte_count);
    del_req->smb_bcc = SmbHtons(&smb_bcc);
    memcpy(del_filename, source, file_name_len);

    return len;
}

static void DCE2_SmbInjectDeletePdu(const DCE2_SmbFileTracker* ftracker)
{
    Packet* inject_pkt = DetectionEngine::get_current_wire_packet();
    Packet* p = DetectionEngine::get_current_packet();

    if (!inject_pkt || inject_pkt->flow != p->flow)
        return;

    const uint32_t len = DCE2_SmbBuildDeletePdu(ftracker);
    if (len)
        p->active->inject_data(inject_pkt, 0, dce2_smb_delete_pdu, len);
}

static FileVerdict DCE2_SmbLookupFileVerdict()
{
    FileContext* file = DCE2_get_main_file_context();

    if ( !file )
        return FILE_VERDICT_UNKNOWN;

    FileVerdict verdict = file->verdict;

    if (verdict == FILE_VERDICT_PENDING)
        verdict = file->file_signature_lookup(DetectionEngine::get_current_packet());

    return verdict;
}

static void DCE2_SmbFinishFileBlockVerdict(DCE2_SmbSsnData* ssd)
{
    FileVerdict verdict = DCE2_SmbLookupFileVerdict();
    if ((verdict == FILE_VERDICT_BLOCK) || (verdict == FILE_VERDICT_REJECT))
    {
        DCE2_SmbInjectDeletePdu(ssd->fb_ftracker);
        DetectionEngine::get_current_packet()->active->set_drop_reason("smb");
    }

    ssd->fb_ftracker = nullptr;
    ssd->block_pdus = false;
}

static void DCE2_SmbFinishFileAPI(DCE2_SmbSsnData* ssd)
{
    Packet* p = DetectionEngine::get_current_packet();
    DCE2_SmbFileTracker* ftracker = ssd->fapi_ftracker;

    if (ftracker == nullptr)
        return;

    FileFlows* file_flows = FileFlows::get_file_flows(p->flow);
    if (!file_flows)
        return;
    bool upload = (ftracker->ff_file_direction == DCE2_SMB_FILE_DIRECTION__UPLOAD);

    if (get_file_processed_size(p->flow) != 0)
    {
        // Never knew the size of the file so never knew when to tell the
        // fileAPI the upload/download was finished.
        if ((ftracker->ff_file_size == 0)
            && (ftracker->ff_bytes_processed != 0))
        {
            if (file_flows->file_process(p, nullptr, 0, SNORT_FILE_END, upload,
                ftracker->file_name_hash))
            {
                if (upload)
                {
                    FileVerdict verdict = DCE2_get_file_verdict();

                    if ((verdict == FILE_VERDICT_BLOCK) || (verdict == FILE_VERDICT_REJECT))
                    {
                        ssd->fb_ftracker = ftracker;
                        if (PacketTracer::is_active())
                            PacketTracer::log("Dce2_smb: smb file verdict %s\n",
                                verdict == FILE_VERDICT_BLOCK ? "block" : "reject");
                    }
                }
            }
            dce2_smb_stats.smb_files_processed++;
        }
    }

    ssd->fapi_ftracker = nullptr;
}

static DCE2_Ret DCE2_SmbFileAPIProcess(DCE2_SmbSsnData* ssd,
    DCE2_SmbFileTracker* ftracker, const uint8_t* data_ptr,
    uint32_t data_len, bool upload)
{
    FilePosition position;

    if (ssd->fb_ftracker && (ssd->fb_ftracker != ftracker))
        return DCE2_RET__SUCCESS;

    // Trim data length if it exceeds the maximum file depth
    if ((ssd->max_file_depth != 0)
        && (ftracker->ff_bytes_processed + data_len) > (uint64_t)ssd->max_file_depth)
        data_len = ssd->max_file_depth - ftracker->ff_bytes_processed;

    if (ftracker->ff_file_size == 0)
    {
        // Don't know the file size.
        if ((ftracker->ff_bytes_processed == 0) && (ssd->max_file_depth != 0)
            && (data_len == (uint64_t)ssd->max_file_depth))
            position = SNORT_FILE_FULL;
        else if (ftracker->ff_bytes_processed == 0)
            position = SNORT_FILE_START;
        else if ((ssd->max_file_depth != 0)
            && ((ftracker->ff_bytes_processed + data_len) == (uint64_t)ssd->max_file_depth))
            position = SNORT_FILE_END;
        else
            position = SNORT_FILE_MIDDLE;
    }
    else
    {
        if ((ftracker->ff_bytes_processed == 0)
            && ((data_len == ftracker->ff_file_size)
            || ((ssd->max_file_depth != 0) && (data_len == (uint64_t)ssd->max_file_depth))))
            position = SNORT_FILE_FULL;
        else if (ftracker->ff_bytes_processed == 0)
            position = SNORT_FILE_START;
        else if (((ftracker->ff_bytes_processed + data_len) >= ftracker->ff_file_size)
            || ((ssd->max_file_depth != 0)
            && ((ftracker->ff_bytes_processed + data_len) == (uint64_t)ssd->max_file_depth)))
            position = SNORT_FILE_END;
        else
            position = SNORT_FILE_MIDDLE;
    }

    Packet* p = DetectionEngine::get_current_packet();
    FileFlows* file_flows = FileFlows::get_file_flows(p->flow);

    if (!file_flows)
        return DCE2_RET__ERROR;

    if (!file_flows->file_process(p, data_ptr, (int)data_len, position, upload,
        ftracker->file_name_hash))
    {
        SMB_DEBUG(dce_smb_trace, DEFAULT_TRACE_OPTION_ID, TRACE_ERROR_LEVEL,
            p, "File API returned FAILURE for (0x%02X) %s\n",
            ftracker->fid_v1, upload ? "UPLOAD" : "DOWNLOAD");

        // Failure.  Abort tracking this file under file API
        return DCE2_RET__ERROR;
    }
    else
    {
        if (((position == SNORT_FILE_START) || (position == SNORT_FILE_FULL))
            && (ftracker->file_name_size != 0))
        {
            file_flows->set_file_name((uint8_t*)ftracker->file_name, ftracker->file_name_size);
        }

        if ((position == SNORT_FILE_FULL) || (position == SNORT_FILE_END))
        {
            if (upload)
            {
                FileVerdict verdict = DCE2_get_file_verdict();

                if ((verdict == FILE_VERDICT_BLOCK) || (verdict == FILE_VERDICT_REJECT)
                    || (verdict == FILE_VERDICT_PENDING))
                {
                    ssd->fb_ftracker = ftracker;
                    if (verdict != FILE_VERDICT_PENDING and PacketTracer::is_active())
                    {
                        PacketTracer::log("Dce2_smb: smb file verdict %s\n",
                            verdict == FILE_VERDICT_BLOCK ? "block" : "reject");
                    }
                }
            }
            ftracker->ff_sequential_only = false;

            dce2_smb_stats.smb_files_processed++;
            return DCE2_RET__FULL;
        }
    }

    return DCE2_RET__SUCCESS;
}

static int DCE2_SmbFileOffsetCompare(const void* a, const void* b)
{
    const DCE2_SmbFileChunk* x = (const DCE2_SmbFileChunk*)a;
    const DCE2_SmbFileChunk* y = (const DCE2_SmbFileChunk*)b;

    if (x->offset > y->offset)
        return 1;
    if (x->offset < y->offset)
        return -1;

    return 0;
}

static int64_t DCE2_SmbFileOffsetDistance(const void* a, const void* b)
{
    uint64_t oa = ((const DCE2_SmbFileChunk*)a)->offset;
    uint64_t ob = ((const DCE2_SmbFileChunk*)b)->offset;

    if (oa >= ob)
        return (int64_t)(oa - ob);

    return -(int64_t)(ob - oa);
}

static void DCE2_SmbFileChunkFree(void* data)
{
    DCE2_SmbFileChunk* fc = (DCE2_SmbFileChunk*)data;

    if (fc == nullptr)
        return;

    if (fc->data != nullptr)
        snort_free((void*)fc->data);

    snort_free((void*)fc);
}

static DCE2_Ret DCE2_SmbHandleOutOfOrderFileData(DCE2_SmbSsnData* ssd,
    DCE2_SmbFileTracker* ftracker, const uint8_t* data_ptr,
    uint32_t data_len, bool upload)
{
    if (ftracker->ff_file_offset == ftracker->ff_bytes_processed)
    {
        uint64_t initial_offset = ftracker->ff_file_offset;
        uint64_t next_offset = initial_offset + data_len;
        const DCE2_SmbFileChunk* file_chunk = (DCE2_SmbFileChunk*)DCE2_ListFirst(
            ftracker->ff_file_chunks);
        DCE2_Ret ret = DCE2_SmbFileAPIProcess(ssd, ftracker, data_ptr, data_len, upload);

        ftracker->ff_bytes_processed += data_len;
        ftracker->ff_file_offset = ftracker->ff_bytes_processed;

        if (ret != DCE2_RET__SUCCESS)
            return ret;

        // Should already be chunks in here if we came into this function
        // with an in order chunk, but check just in case.
        if (file_chunk == nullptr)
            return DCE2_RET__ERROR;

        while (file_chunk != nullptr)
        {
            if (file_chunk->offset > next_offset)
                break;

            if (file_chunk->offset == next_offset)
            {
                ret = DCE2_SmbFileAPIProcess(ssd, ftracker,
                    file_chunk->data, file_chunk->length, upload);

                ftracker->ff_bytes_processed += file_chunk->length;
                ftracker->ff_file_offset = ftracker->ff_bytes_processed;

                if (ret != DCE2_RET__SUCCESS)
                    return ret;

                next_offset = file_chunk->offset + file_chunk->length;
            }

            ftracker->ff_bytes_queued -= file_chunk->length;
            DCE2_ListRemoveCurrent(ftracker->ff_file_chunks);

            file_chunk = (DCE2_SmbFileChunk*)DCE2_ListNext(ftracker->ff_file_chunks);
        }

        if (initial_offset == 0)
            DCE2_SmbResetFileChunks(ftracker);
    }
    else
    {
        if (ftracker->ff_file_chunks == nullptr)
        {
            ftracker->ff_file_chunks = DCE2_ListNew(DCE2_LIST_TYPE__SORTED,
                DCE2_SmbFileOffsetCompare, DCE2_SmbFileChunkFree,
                nullptr, DCE2_LIST_FLAG__NO_DUPS);

            if (ftracker->ff_file_chunks == nullptr)
                return DCE2_RET__ERROR;
        }

        if (ftracker->ff_file_chunks->num_nodes >= ((dce2SmbProtoConf*)ssd->sd.config)->smb_max_file_chunks)
        {
            dce_alert(GID_DCE2, DCE2_SMB_EXCESSIVE_FILE_CHUNKS,
                reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats), ssd->sd);

            Packet* p = DetectionEngine::get_current_packet();
            p->active->block_session(p, true);

            return DCE2_RET__ERROR;
        }

        DCE2_SmbFileChunk* file_chunk = (DCE2_SmbFileChunk*)snort_calloc(
            sizeof(DCE2_SmbFileChunk));
        file_chunk->data = (uint8_t*)snort_calloc(data_len);

        file_chunk->offset = ftracker->ff_file_offset;
        file_chunk->length = data_len;
        memcpy(file_chunk->data, data_ptr, data_len);
        ftracker->ff_bytes_queued += data_len;

        DCE2_Ret ret;
        if ((ret = DCE2_ListInsertSorted(ftracker->ff_file_chunks,
            (void*)file_chunk, (void*)file_chunk,
            DCE2_SmbFileOffsetDistance)) != DCE2_RET__SUCCESS)
        {
            snort_free((void*)file_chunk->data);
            snort_free((void*)file_chunk);
            ftracker->ff_bytes_queued -= data_len;

            if (ret != DCE2_RET__DUPLICATE)
                return DCE2_RET__ERROR;
        }
    }

    return DCE2_RET__SUCCESS;
}

/********************************************************************
 * Function: DCE2_SmbProcessFileData()
 *
 * Purpose:
 *  Processes regular file data send via reads/writes.  Sends
 *  data to the file API for type id and signature and sets the
 *  file data ptr for rule inspection.
 *
 * Arguments:
 *  DCE2_SmbSsnData *      - pointer to SMB session data
 *  DCE2_SmbFileTracker *  - pointer to file tracker
 *  const uint8_t *        - pointer to file data
 *  uint32_t               - length of file data
 *  bool                   - whether it's an upload (true) or
 *                           download (false)
 *
 * Returns: None
 *
 ********************************************************************/
void DCE2_SmbProcessFileData(DCE2_SmbSsnData* ssd,
    DCE2_SmbFileTracker* ftracker, const uint8_t* data_ptr,
    uint32_t data_len, bool upload)
{
    bool cur_upload = DCE2_SmbFileUpload(ftracker->ff_file_direction) ? true : false;
    int64_t file_data_depth = DCE2_ScSmbFileDepth((dce2SmbProtoConf*)ssd->sd.config);

    if (data_len == 0)
        return;

    // Account for wrapping.  Not likely but just in case.
    if ((ftracker->ff_bytes_processed + data_len) < ftracker->ff_bytes_processed)
    {
        DCE2_SmbRemoveFileTracker(ssd, ftracker);
        return;
    }

    if ((ftracker->ff_bytes_processed == 0)
        && DCE2_SmbFileDirUnknown(ftracker->ff_file_direction))
    {
        ftracker->ff_file_direction =
            upload ? DCE2_SMB_FILE_DIRECTION__UPLOAD : DCE2_SMB_FILE_DIRECTION__DOWNLOAD;
    }
    else if (cur_upload != upload)
    {
        if (cur_upload)
        {
            // Went from writing to reading.  Ignore the read.
            return;
        }

        // Went from reading to writing.  Consider the transfer done
        // and remove the file tracker.
        DCE2_SmbRemoveFileTracker(ssd, ftracker);
        return;
    }

    if ((file_data_depth != -1) &&
        ((ftracker->ff_file_offset == ftracker->ff_bytes_processed) &&
        ((file_data_depth == 0) || (ftracker->ff_bytes_processed < (uint64_t)file_data_depth))))
    {
        const uint8_t max_writex_detects =
            DCE2_ScSmbMaxWriteXDetects((const dce2SmbProtoConf*)ssd->sd.config);

        if (dce2_smb_in_writeandx && max_writex_detects
            && (dce2_smb_writeandx_detects >= max_writex_detects))
        {
            SMB_DEBUG(dce_smb_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL,
                DetectionEngine::get_current_packet(),
                "Chained WriteAndX detections exceeded %hhu on this message - blocking\n",
                max_writex_detects);

            dce_alert(GID_DCE2, DCE2_SMB_EXCESSIVE_CHAINED_WRITEX,
                reinterpret_cast<dce2CommonStats*>(&dce2_smb_stats), ssd->sd);

            // Stops the chain walk via the block_pdus check at the top of the loop in
            // DCE2_SmbProcessCommand; returning also skips the file API below.
            ssd->block_pdus = true;

            return;
        }

        if (dce2_smb_in_writeandx)
            dce2_smb_writeandx_detects++;

        set_file_data(data_ptr, (data_len > UINT16_MAX) ? UINT16_MAX : (uint16_t)data_len);
        DCE2_FileDetect();
        set_file_data(nullptr, 0);
    }

    if (ftracker == ssd->fapi_ftracker)
    {
        DCE2_Ret ret;

        if ((ftracker->ff_file_offset != ftracker->ff_bytes_processed)
            || !DCE2_ListIsEmpty(ftracker->ff_file_chunks))
        {
            if ((ssd->max_file_depth != 0)
                && (ftracker->ff_file_offset >= (uint64_t)ssd->max_file_depth))
            {
                // If the offset is beyond the max file depth, ignore it.
                return;
            }
            else if (upload && (data_len == 1)
                && (ftracker->ff_file_offset > ftracker->ff_bytes_processed))
            {
                // Sometimes a write one byte is done at a high offset, I'm
                // guessing to make sure the system has sufficient disk
                // space to complete the full write.  Ignore it because it
                // will likely be overwritten.
                return;
            }

            if ((ftracker->ff_file_offset == 0) && (ftracker->ff_bytes_processed != 0))
            {
                // Sometimes initial reads/writes are out of order to get file info
                // such as an icon, then proceed to write in order.  Usually the
                // first read/write is at offset 0, then the next ones are somewhere
                // off in the distance.  Reset and continue on below.
                DCE2_SmbResetFileChunks(ftracker);
                ftracker->ff_bytes_processed = 0;
            }
            else if (ftracker->ff_file_offset < ftracker->ff_bytes_processed)
            {
                SMB_DEBUG(dce_smb_trace, DEFAULT_TRACE_OPTION_ID, TRACE_INFO_LEVEL,
                    DetectionEngine::get_current_packet(), "File offset %" PRIu64 " is less than bytes processed %"
                    PRIu64 " - aborting.\n", ftracker->ff_file_offset,
                    ftracker->ff_bytes_processed);

                DCE2_SmbAbortFileAPI(ssd);
                DCE2_SmbSetNewFileAPIFileTracker(ssd);
                return;
            }
            else
            {
                ret = DCE2_SmbHandleOutOfOrderFileData(ssd, ftracker, data_ptr, data_len, upload);
                if (ret != DCE2_RET__SUCCESS)
                {
                    DCE2_SmbAbortFileAPI(ssd);
                    DCE2_SmbSetNewFileAPIFileTracker(ssd);
                }
                return;
            }
        }

        ret = DCE2_SmbFileAPIProcess(ssd, ftracker, data_ptr, data_len, upload);

        ftracker->ff_bytes_processed += data_len;
        ftracker->ff_file_offset = ftracker->ff_bytes_processed;

        if (ret != DCE2_RET__SUCCESS)
        {
            DCE2_SmbAbortFileAPI(ssd);
            DCE2_SmbSetNewFileAPIFileTracker(ssd);
        }
    }
    else
    {
        if (ftracker->ff_file_offset == ftracker->ff_bytes_processed)
        {
            ftracker->ff_bytes_processed += data_len;
            ftracker->ff_file_offset = ftracker->ff_bytes_processed;
        }

        if ((file_data_depth == -1)
            || ((file_data_depth != 0)
            && (ftracker->ff_bytes_processed >= (uint64_t)file_data_depth)))
        {
            // Bytes processed is at or beyond file data depth - finished.
            DCE2_SmbRemoveFileTracker(ssd, ftracker);
            return;
        }
    }
}

void DCE2_FileDetect()
{
    Packet* top_pkt = DetectionEngine::get_current_packet();
    DetectionEngine::detect(top_pkt);
    dce2_detected = 1;
}

static void DCE2_SmbSetNewFileAPIFileTracker(DCE2_SmbSsnData* ssd)
{
    assert(ssd);

    DCE2_SmbFileTracker* ftracker = &ssd->ftracker;
    if ((ftracker != ssd->fapi_ftracker) && (ftracker->fid_v1 != DCE2_SENTINEL)
        && !ftracker->is_ipc && ftracker->ff_sequential_only
        && (ftracker->ff_bytes_processed == 0))
    {
        ssd->fapi_ftracker = ftracker;
        return;
    }

    // Master walked a splayed list and took the first eligible tracker. Since
    // insertions and successful finds moved a tracker to the head, reproduce
    // that MRU order by selecting the eligible tracker with the largest stamp.
    DCE2_SmbFileTracker* best = nullptr;
    for (auto& [fid, ft] : ssd->ftrackers)
    {
        if ((ft != ssd->fapi_ftracker) && (ft->fid_v1 != DCE2_SENTINEL)
            && !ft->is_ipc && ft->ff_sequential_only
            && (ft->ff_bytes_processed == 0))
        {
            if ((best == nullptr) || (ft->seq > best->seq))
                best = ft;
        }
    }

    ssd->fapi_ftracker = best;
}

void DCE2_Update_Ftracker_from_ReqTracker(DCE2_SmbFileTracker* ftracker,
    DCE2_SmbRequestTracker* cur_rtracker)
{
    DCE2_SmbReleaseRequestName(cur_rtracker);
    ftracker->file_name = cur_rtracker->file_name;
    ftracker->file_name_size = ftracker->file_name ? cur_rtracker->file_name_size : 0;
    DCE2_SmbChargeTracker(ftracker, ftracker->file_name_size);
    ftracker->file_name_unicode = ftracker->file_name && cur_rtracker->file_name_unicode;
    ftracker->file_name_hash = ftracker->file_name_size ?
        str_to_hash((const uint8_t*)ftracker->file_name, ftracker->file_name_size) : 0;
    cur_rtracker->file_name = nullptr;
    cur_rtracker->file_name_size = 0;
    cur_rtracker->file_name_unicode = false;
}

#ifdef UNIT_TEST
#include "catch/snort_catch.h"

#include <memory>
#include <vector>

// Check the generated DELETE bytes directly, including names whose first bytes
// look like a Unicode prefix despite an ASCII request header.
static void DCE2_SmbCheckDeleteName(const uint8_t* name, uint32_t name_len, bool unicode,
    const uint8_t* expected, size_t expected_len)
{
    DCE2_SmbRequestTracker request{};
    request.file_name_unicode = unicode;
    request.file_name = DCE2_SmbGetFileName(name, name_len, unicode, &request.file_name_size);
    REQUIRE(request.file_name != nullptr);
    std::unique_ptr<char, decltype(&snort_free)> owned(request.file_name, snort_free);

    DCE2_SmbFileTracker file{};
    file.tid_v1 = 0x1234;
    file.uid_v1 = 0x5678;
    DCE2_Update_Ftracker_from_ReqTracker(&file, &request);
    CHECK(request.file_name == nullptr);
    CHECK(request.file_name_unicode == false);
    CHECK(file.file_name_unicode == unicode);

    const uint32_t len = DCE2_SmbBuildDeletePdu(&file);
    REQUIRE(len != 0);
    const auto* nb_hdr = reinterpret_cast<const NbssHdr*>(dce2_smb_delete_pdu);
    const auto* smb_hdr = reinterpret_cast<const SmbNtHdr*>(dce2_smb_delete_pdu + sizeof(*nb_hdr));
    const auto* del_req = reinterpret_cast<const SmbDeleteReq*>(
        reinterpret_cast<const uint8_t*>(smb_hdr) + sizeof(*smb_hdr));
    const auto* copied_name = reinterpret_cast<const uint8_t*>(del_req) + sizeof(*del_req) + 1;

    CHECK(ntohs(nb_hdr->length) + sizeof(*nb_hdr) == len);
    const bool injected_unicode = SmbUnicode(smb_hdr);
    CHECK(injected_unicode == unicode);
    CHECK(snort::alignedNtohs(&smb_hdr->smb_tid) == file.tid_v1);
    CHECK(snort::alignedNtohs(&smb_hdr->smb_uid) == file.uid_v1);
    CHECK(snort::alignedNtohs(&del_req->smb_bcc) == expected_len + 1);
    CHECK(*(copied_name - 1) == SMB_FMT__ASCII);
    CHECK(memcmp(copied_name, expected, expected_len) == 0);
}

TEST_CASE("SMB DELETE retains an ASCII filename that starts with a Unicode BOM", "[dce_smb]")
{
    DCE2_SmbInitDeletePdu();
    const uint8_t name[] = { 0xff, 0xfe, '.', 'E', 'X', 'E', 0 };
    DCE2_SmbCheckDeleteName(name, sizeof(name), false, name, sizeof(name));
}

TEST_CASE("SMB DELETE uses the filename's original encoding on successive injections", "[dce_smb]")
{
    DCE2_SmbInitDeletePdu();
    const uint8_t unicode_name[] = { 'A', 0, 0, 0 };
    DCE2_SmbCheckDeleteName(unicode_name, sizeof(unicode_name), true,
        unicode_name, sizeof(unicode_name));

    const uint8_t ascii_name[] = { 'B', 0 };
    DCE2_SmbCheckDeleteName(ascii_name, sizeof(ascii_name), false,
        ascii_name, sizeof(ascii_name));
}

TEST_CASE("SMB DELETE skips missing and oversized filenames", "[dce_smb]")
{
    DCE2_SmbInitDeletePdu();
    DCE2_SmbFileTracker file{};
    CHECK(DCE2_SmbBuildDeletePdu(&file) == 0);

    const size_t fixed_size = sizeof(NbssHdr) + sizeof(SmbNtHdr) + sizeof(SmbDeleteReq) + 1;
    std::vector<char> oversized(sizeof(dce2_smb_delete_pdu) - fixed_size + 1, 'A');
    oversized.back() = 0;
    file.file_name = oversized.data();
    file.file_name_size = oversized.size() - 1;
    CHECK(DCE2_SmbBuildDeletePdu(&file) == 0);

    file.file_name_unicode = true;
    file.file_name_size = 1;
    CHECK(DCE2_SmbBuildDeletePdu(&file) == 0);
}

TEST_CASE("SMB request cleanup releases a pending file name", "[dce_smb]")
{
    size_t session_bytes = 0;
    DCE2_SmbRequestTracker request{};
    request.mid = 1;
    request.ttracker.mem_owner = &session_bytes;

    const uint8_t name[] = { 'A', '.', 'T', 'X', 'T', 0 };
    request.file_name = DCE2_SmbGetFileName(name, sizeof(name), false, &request.file_name_size);
    REQUIRE(request.file_name != nullptr);
    DCE2_SmbChargeRequestName(&request);
    CHECK(session_bytes == request.file_name_size);

    // an unanswered open: the name must be released before the owner is cleared
    DCE2_SmbCleanRequestTracker(&request);
    CHECK(request.file_name == nullptr);
    CHECK(session_bytes == 0);
}
#endif
