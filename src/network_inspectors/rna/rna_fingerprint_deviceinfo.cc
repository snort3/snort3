//--------------------------------------------------------------------------
// Copyright (C) 2019-2026 Cisco and/or its affiliates. All rights reserved.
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

// rna_fingerprint_deviceinfo.cc author Umang Sharma <umasharm@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "rna_fingerprint_deviceinfo.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <unordered_set>

#include "helpers/discovery_filter.h"
#include "log/messages.h"
#include "main/thread.h"
#include "protocols/eth.h"
#include "protocols/layer.h"
#include "pub_sub/deviceinfo_events.h"

#include "deviceinfo_stash.h"
#include "rna_flow.h"
#include "rna_logger.h"
#include "rna_logger_common.h"
#include "rna_module.h"

#ifdef UNIT_TEST
#include "catch/snort_catch.h"
#endif

using namespace snort;

static THREAD_LOCAL DeviceInfoFpProcessor* deviceinfo_fp_processor = nullptr;

DeviceInfoFpProcessor* get_deviceinfo_fp_processor()
{
    return deviceinfo_fp_processor;
}

void set_deviceinfo_fp_processor(DeviceInfoFpProcessor* processor)
{
    deviceinfo_fp_processor = processor;
}

namespace snort {

void DeviceInfoRowFingerprint::set_field(DeviceInfoFieldType type, const std::string& pattern, 
    const std::string& value)
{
    if (pattern.empty())
        return;
    patterns[type] = pattern;
    values[type] = value;
    field_mask |= DEVICEINFO_FIELD_TO_MASK[type];
}

bool DeviceInfoRowFingerprint::parse_mac(const std::string& mac, uint8_t (&addr)[3])
{
    uint8_t octets[3] = { };
    size_t count = 0;
    size_t start = 0;
    size_t end;

    do
    {
        end = mac.find(':', start);
        const std::string octet = mac.substr(start, end - start);

        if (octet.empty() or octet.size() > 2 or
            octet.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
            return false;

        if (count < sizeof(octets))
            octets[count++] = static_cast<uint8_t>(strtoul(octet.c_str(), nullptr, 16));

        start = end + 1;
    }
    while (end != std::string::npos);

    memcpy(addr, octets, sizeof(octets));
    return true;
}

void DeviceInfoRowFingerprint::set_mac(const std::string& mac)
{
    if (mac.empty())
        return;
    mac_addr_set = parse_mac(mac, mac_addr);
}

DeviceInfoFpProcessor::~DeviceInfoFpProcessor()
{
    delete service_type_mpse;
}

void DeviceInfoFpProcessor::make_mpse(bool priority)
{
    if (priority)
    {
        delete service_type_mpse;
        service_type_mpse = nullptr;
    }

    if (service_type_mpse or service_type_fps.empty())
        return;

    service_type_mpse = new SearchTool;
    for (std::pair<const std::string, DeviceInfoProtoFingerprint>& kv : service_type_fps)
        service_type_mpse->add(kv.second.service_type.c_str(), kv.second.service_type.size(), &kv.second);
    service_type_mpse->prep();
}

static int collect_rows(void* id, void*, int, void* data, void*)
{
    DeviceInfoProtoFingerprint* proto_fp = static_cast<DeviceInfoProtoFingerprint*>(id);
    std::vector<const DeviceInfoRowFingerprint*>* rows = static_cast<std::vector<const DeviceInfoRowFingerprint*>*>(data);
    for (const DeviceInfoRowFingerprint& row : proto_fp->rows)
        rows->push_back(&row);
    return 0;
}

void DeviceInfoFpProcessor::get_rows(const char* service, 
    std::vector<const DeviceInfoRowFingerprint*>& rows)
{
    rows.clear();
    if (!service_type_mpse)
        return;
    service_type_mpse->find_all(service, strlen(service), collect_rows, false, &rows);
}

void DeviceInfoFpProcessor::push(const DeviceInfoRawFingerprint& raw_fp)
{
    DeviceInfoProtoFingerprint& proto_fp = service_type_fps[raw_fp.service_type];
    proto_fp.service_type = raw_fp.service_type;

    DeviceInfoRowFingerprint row;
    row.fpid = raw_fp.fpid;
    row.fpuuid = raw_fp.fpuuid;
    row.fp_type = raw_fp.fp_type;
    row.set_field(DEVICEINFO_FIELD_MANUFACTURER, raw_fp.manufacturer_pattern, raw_fp.manufacturer);
    row.set_field(DEVICEINFO_FIELD_MODEL, raw_fp.model_pattern, raw_fp.model);
    row.set_field(DEVICEINFO_FIELD_DEVICENAME, raw_fp.devicename_pattern, raw_fp.devicename);
    row.set_field(DEVICEINFO_FIELD_VERSION, raw_fp.version_pattern, raw_fp.version_value);
    row.cpe_prefix = raw_fp.cpe_prefix;
    row.cpe_version = raw_fp.version_value;
    row.cpe_postfix = raw_fp.cpe_postfix;
    row.set_mac(raw_fp.mac_addr);

    proto_fp.rows.push_back(std::move(row));
}

static bool parse_oui_key(const std::string& oui_str, uint32_t& key)
{
    if (oui_str.size() != 6)
        return false;

    if (!std::all_of(oui_str.begin(), oui_str.end(),
        [](unsigned char c) { return std::isxdigit(c); }))
        return false;

    key = (uint32_t)std::stoul(oui_str, nullptr, 16);
    return true;
}

bool DeviceInfoFpProcessor::push_oui(const std::string& vendor,
    const std::vector<std::string>& aliases, const std::vector<std::string>& oui_list)
{
    std::vector<uint32_t> new_keys;
    std::unordered_set<uint32_t> oui_listed_keys;
    for (const std::string& oui_str : oui_list)
    {
        uint32_t key;
        if (!parse_oui_key(oui_str, key))
        {
            WarningMessage("DeviceInfoFpProcessor: ignoring invalid OUI '%s' for vendor '%s'\n",
                oui_str.c_str(), vendor.c_str());
            continue;
        }

        if (oui_map.find(key) != oui_map.end() or !oui_listed_keys.insert(key).second)
        {
            WarningMessage("DeviceInfoFpProcessor: ignoring previously seen OUI '%s' for vendor '%s'\n",
                oui_str.c_str(), vendor.c_str());
            continue;
        }

        new_keys.push_back(key);
    }

    if (new_keys.empty())
        return false;

    oui_entries.push_back({ vendor, aliases });
    const OuiEntry* eptr = &oui_entries.back();

    for (uint32_t key : new_keys)
        oui_map.emplace(key, eptr);

    return true;
}

const OuiEntry* DeviceInfoFpProcessor::lookup_oui(const uint8_t mac[3]) const
{
    uint32_t key = ((uint32_t)mac[0] << 16) | ((uint32_t)mac[1] << 8) | mac[2];
    auto it = oui_map.find(key);
    return it != oui_map.end() ? it->second : nullptr;
}

}

static bool is_printable_string(const char* str)
{
    if (!str || !*str)
        return false;
    for (const char* p = str; *p; ++p)
    {
        if (!std::isprint(static_cast<unsigned char>(*p)))
            return false;
    }
    return true;
}

static std::string clean_field_value(const std::string& value)
{
    std::string clean;
    for (char c : value)
    {
        if (static_cast<unsigned char>(c) < 128 && std::isprint(c) && c != ',')
            clean += c;
    }
    return clean;
}

static bool match_row_fields(const snort::DeviceInfoRowFingerprint* row,
    const std::vector<std::pair<std::string, std::string>>& kv_pairs,
    std::string* extracted_values)
{
    uint8_t matched_mask = 0;
    
    for (const std::pair<std::string, std::string>& kv : kv_pairs)
    {
        std::string kv_string = kv.first + "=" + kv.second;
        
        for (uint8_t t = 0; t < snort::DEVICEINFO_FIELD_MAX; t++)
        {
            if (row->patterns[t].empty())
                continue;
            
            if (kv_string.find(row->patterns[t]) != std::string::npos)
            {
                matched_mask |= snort::DEVICEINFO_FIELD_TO_MASK[t];
                if (row->values[t].empty())
                    extracted_values[t] = kv.second;
                else
                    extracted_values[t] = row->values[t];
            }
        }
    }
    
    return (matched_mask == row->field_mask);
}

static bool any_vendor_row_matches(const std::vector<const snort::DeviceInfoRowFingerprint*>& rows,
    const std::vector<std::pair<std::string, std::string>>& kv_pairs)
{
    static const std::string any_manufacturer = "manufacturer=";
    for (const snort::DeviceInfoRowFingerprint* row : rows)
    {
        const std::string& pattern = row->patterns[snort::DEVICEINFO_FIELD_MANUFACTURER];
        if (pattern.empty() || pattern == any_manufacturer)
            continue;
        std::string unused[snort::DEVICEINFO_FIELD_MAX];
        if (match_row_fields(row, kv_pairs, unused))
            return true;
    }
    return false;
}

static RnaTracker get_client_rna_tracker(const snort::Packet* p, RNAFlow* rna_flow)
{
    return rna_flow->get_client(p->flow->client_ip);
}

static RnaTracker get_server_rna_tracker(const snort::Packet* p, RNAFlow* rna_flow)
{
    return rna_flow->get_server(p->flow->server_ip);
}

static const struct in6_addr* get_deviceinfo_ip(const snort::Packet* p)
{
    return reinterpret_cast<const struct in6_addr*>(p->is_from_server() ?
        p->flow->server_ip.get_ip6_ptr() : p->flow->client_ip.get_ip6_ptr());
}

static void log_device_name_change(const std::string& clean_device_name, RnaTracker& rt,
    const snort::Packet* pkt, RnaLogger& logger, uint8_t* mac_addr, bool priority)
{
    if (!is_printable_string(clean_device_name.c_str()))
        return;
    if (rt->set_device_name(clean_device_name.c_str(), priority))
    {
        debug_logf(rna_trace, pkt, "DeviceInfo: logging CHANGE_DEVICE_NAME event, name='%s'\n",
            clean_device_name.c_str());
        logger.log(RNA_EVENT_CHANGE, CHANGE_DEVICE_NAME, pkt, rt,
            get_deviceinfo_ip(pkt),
            rt->get_last_seen_mac(mac_addr), nullptr, packet_time(),
            nullptr, clean_device_name.c_str());
    }
}

enum class MacVendorCheck { ABSENT, MATCH, ALIAS_MATCH, MISMATCH };

static MacVendorCheck check_mac_vendor(const snort::Packet* pkt, const OuiEntry* oui_entry,
    const std::vector<std::pair<std::string, std::string>>& txt_kv_pairs, bool peg)
{
    for (const std::pair<std::string, std::string>& kv : txt_kv_pairs)
    {
        if (kv.first != "manufacturer")
            continue;

        const std::vector<std::string>& aliases = oui_entry->aliases;
        bool is_vendor = kv.second == oui_entry->vendor;
        bool is_alias = !is_vendor &&
            std::find(aliases.begin(), aliases.end(), kv.second) != aliases.end();

        if (is_vendor || is_alias)
        {
            if (peg)
                ++rna_stats.mac_vendor_match;
            return is_vendor ? MacVendorCheck::MATCH : MacVendorCheck::ALIAS_MATCH;
        }

        if (peg)
        {
            ++rna_stats.mac_vendor_mismatch;
            trace_logf(rna_trace, pkt, "DeviceInfo: manufacturer mismatch - "
                "MAC vendor '%s', client reported '%s'\n",
                oui_entry->vendor.c_str(), kv.second.c_str());
        }
        return MacVendorCheck::MISMATCH;
    }
    return MacVendorCheck::ABSENT;
}

static std::vector<std::pair<std::string, std::string>> build_mac_vendor_kv_pairs(
    const std::vector<std::pair<std::string, std::string>>& txt_kv_pairs,
    const OuiEntry* oui_entry)
{
    std::vector<std::pair<std::string, std::string>> mac_kv_pairs = txt_kv_pairs;
    bool found_manufacturer = false;

    for (std::pair<std::string, std::string>& kv : mac_kv_pairs)
    {
        if (kv.first == "manufacturer")
        {
            kv.second = oui_entry->vendor;
            found_manufacturer = true;
        }
    }
    if (!found_manufacturer)
        mac_kv_pairs.emplace_back("manufacturer", oui_entry->vendor);

    return mac_kv_pairs;
}

void RnaDeviceDiscovery::process(const snort::DeviceInfoEvent* event, RnaLogger& logger,
    DiscoveryFilter& filter, bool mac_prefix_enabled)
{
    DeviceInfoFpProcessor* processor = get_deviceinfo_fp_processor();
    if (!processor)
        return;

    if (!processor->has_pattern())
        return;

    const Packet* pkt = event->get_packet();
    const DeviceInfoEvent::DeviceInfoMap& device_info_map = event->get_device_info_map();

    if (device_info_map.empty())
        return;

    RNAFlow* rna_flow = static_cast<RNAFlow*>(pkt->flow->get_flow_data(RNAFlow::inspector_id));
    if (!rna_flow)
        return;

    bool from_server = pkt->is_from_server();
    FlowCheckDirection dir = from_server ? FlowCheckDirection::DF_SERVER : FlowCheckDirection::DF_CLIENT;
    if (!filter.is_host_monitored(pkt, nullptr, nullptr, dir))
        return;

    RnaTracker rt = from_server ? get_server_rna_tracker(pkt, rna_flow) : get_client_rna_tracker(pkt, rna_flow);
    if (!rt)
        return;

    if (!rt->is_visible())
        return;
    rt->update_last_seen();

    uint8_t mac_addr[MAC_SIZE] = {};

    const OuiEntry* oui_entry = nullptr;
    if (mac_prefix_enabled && processor->has_oui_entries() && pkt->is_eth())
    {
        const eth::EtherHdr* eh = layer::get_eth_layer(pkt);
        if (eh)
            oui_entry = processor->lookup_oui(eh->ether_src);
    }

    bool vendor_pegged = false;

    for (const std::pair<const std::pair<std::string, std::string>, std::vector<std::pair<std::string, std::string>>>& entry : device_info_map)
    {
        const std::string& service_type = entry.first.first;
        const std::string& device_name = entry.first.second;
        const std::vector<std::pair<std::string, std::string>>& txt_kv_pairs = entry.second;

        if (device_name.empty() || service_type.empty())
            continue;

        if (!is_printable_string(device_name.c_str()))
            continue;

        std::string clean_device_name = clean_field_value(device_name);

        MacVendorCheck vendor_check = MacVendorCheck::ABSENT;
        if (oui_entry)
        {
            vendor_check = check_mac_vendor(pkt, oui_entry, txt_kv_pairs, !vendor_pegged);
            if (vendor_check != MacVendorCheck::ABSENT)
                vendor_pegged = true;
        }

        std::vector<const DeviceInfoRowFingerprint*> rows;
        processor->get_rows(service_type.c_str(), rows);

        if (rows.empty())
        {
            debug_logf(rna_trace, pkt, "DeviceInfo: no fingerprint rows found for service %s\n", service_type.c_str());
            log_device_name_change(clean_device_name, rt, pkt, logger, mac_addr, false);
            continue;
        }

        std::vector<MatchedRowInfo> matched_rows;
        const MatchedRowInfo* best_hardware_row = nullptr;
        bool any_row_matched = false;

        bool mac_vendor_only = oui_entry && vendor_check != MacVendorCheck::MATCH &&
            !any_vendor_row_matches(rows, txt_kv_pairs);
        std::vector<std::pair<std::string, std::string>> mac_kv_pairs;
        if (mac_vendor_only)
            mac_kv_pairs = build_mac_vendor_kv_pairs(txt_kv_pairs, oui_entry);
        const std::vector<std::pair<std::string, std::string>>& kv_pairs =
            mac_vendor_only ? mac_kv_pairs : txt_kv_pairs;

        for (const DeviceInfoRowFingerprint* row : rows)
        {
            std::string extracted_values[DEVICEINFO_FIELD_MAX];

            bool matched = match_row_fields(row, kv_pairs, extracted_values);

            if (!matched)
                continue;

            any_row_matched = true;

            MatchedRowInfo info;
            info.row = row;
            for (uint8_t i = 0; i < DEVICEINFO_FIELD_MAX; i++)
                info.field_values[i] = clean_field_value(extracted_values[i]);
            info.field_values[DEVICEINFO_FIELD_DEVICENAME] = clean_field_value(device_name);

            info.hardware_info = info.field_values[DEVICEINFO_FIELD_MANUFACTURER] +
                (info.field_values[DEVICEINFO_FIELD_MANUFACTURER].empty() || info.field_values[DEVICEINFO_FIELD_MODEL].empty() ? "" : " ") +
                info.field_values[DEVICEINFO_FIELD_MODEL];

            info.has_predefined_model = (row->field_mask & DEVICEINFO_MASK_MODEL) && !row->values[DEVICEINFO_FIELD_MODEL].empty();
            info.has_hardware = (row->field_mask & (DEVICEINFO_MASK_MODEL | DEVICEINFO_MASK_MANUFACTURER)) &&
                !info.hardware_info.empty() && is_printable_string(info.hardware_info.c_str());

            if (row->field_mask & DEVICEINFO_MASK_VERSION)
                info.os_cpe = row->cpe_prefix + info.field_values[DEVICEINFO_FIELD_VERSION] + row->cpe_postfix;

            if (!(row->field_mask & DEVICEINFO_MASK_VERSION) &&
                (!info.row->cpe_prefix.empty() || !info.row->cpe_postfix.empty()))
            {
                const std::string hw_cpe = info.row->cpe_prefix +
                    info.row->cpe_version + info.row->cpe_postfix;
                if (!hw_cpe.empty())
                {
                    StashGenericObject* stash_obj = nullptr;
                    DeviceInfoStash* di_stash = nullptr;
                    if (pkt->flow->get_attr(STASH_DEVICEINFO, stash_obj))
                        di_stash = static_cast<DeviceInfoStash*>(stash_obj);
                    if (!di_stash)
                    {
                        di_stash = new DeviceInfoStash();
                        pkt->flow->set_attr(STASH_DEVICEINFO, di_stash);
                    }

                    std::vector<std::string>& stashed = di_stash->deviceinfo;
                    if (std::find(stashed.begin(), stashed.end(), hw_cpe) == stashed.end())
                    {
                        stashed.emplace_back(hw_cpe);
#ifdef REG_TEST
                        debug_logf(rna_trace, pkt, "DeviceInfo: stashed hardware CPE for fingerprint %u, cpe='%s'\n",
                            info.row->fpid, hw_cpe.c_str());
#endif
                    }
                }
            }

            if (!rt->add_deviceinfo_fingerprint(row->fpid))
                continue;

            matched_rows.push_back(std::move(info));
        }

        log_device_name_change(clean_device_name, rt, pkt, logger, mac_addr, any_row_matched);

        if (matched_rows.empty())
            continue;

        for (const MatchedRowInfo& info : matched_rows)
        {
            if (!info.has_hardware)
                continue;
            if (!best_hardware_row)
                best_hardware_row = &info;
            else if (info.has_predefined_model && !best_hardware_row->has_predefined_model)
                best_hardware_row = &info;
        }

        const std::string& preferred_hardware_info = best_hardware_row ? best_hardware_row->hardware_info : "";

        bool os_logged = false;
        for (const MatchedRowInfo& info : matched_rows)
        {
            if (!os_logged &&
                (info.row->field_mask & DEVICEINFO_MASK_VERSION) && !info.os_cpe.empty())
            {
                const std::string& hw_for_os = info.hardware_info.empty() ? preferred_hardware_info : info.hardware_info;
                const char* hw_for_os_c = is_printable_string(hw_for_os.c_str()) ? hw_for_os.c_str() : nullptr;

                debug_logf(rna_trace, pkt, "DeviceInfo: logging NEW_OS event for fingerprint %u, os_cpe='%s'\n",
                    info.row->fpid, info.os_cpe.c_str());
                std::vector<const char*> cpes;
                cpes.push_back(info.os_cpe.c_str());
                FpFingerprint fp;
                fp.fpid = info.row->fpid;
                fp.fpuuid = info.row->fpuuid;
                fp.fp_type = FpFingerprint::FpType::FP_TYPE_DEVICEINFO;

                logger.log(RNA_EVENT_NEW, NEW_OS, pkt, rt,
                    get_deviceinfo_ip(pkt),
                    rt->get_last_seen_mac(mac_addr), &fp, &cpes, packet_time(), hw_for_os_c);
                os_logged = true;
            }
        }

        if (best_hardware_row && rt->set_deviceinfo_hardware(best_hardware_row->hardware_info, best_hardware_row->has_predefined_model))
        {
            debug_logf(rna_trace, pkt, "DeviceInfo: logging NEW_OS hardware event for fingerprint %u, hardware='%s'\n",
                best_hardware_row->row->fpid, best_hardware_row->hardware_info.c_str());
            logger.log(RNA_EVENT_NEW, NEW_OS, pkt, rt,
                get_deviceinfo_ip(pkt),
                rt->get_last_seen_mac(mac_addr), best_hardware_row->row, packet_time(),
                best_hardware_row->hardware_info.c_str(), nullptr);
        }
    }
}

#ifdef UNIT_TEST

TEST_CASE("get_rows_basic", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor deviceinfo_processor;
    set_deviceinfo_fp_processor(&deviceinfo_processor);
    DeviceInfoFpProcessor* processor = get_deviceinfo_fp_processor();
    CHECK(processor == &deviceinfo_processor);

    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100606;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "680f888c-8f20-4fed-ad9b-c9875d206fcb";
    rawfp.service_type = "_airplay._tcp.local";
    rawfp.manufacturer_pattern = "manufacturer=";
    rawfp.model_pattern = "model=";
    processor->push(rawfp);
    processor->make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor->get_rows("_airplay._tcp.local", rows);
    CHECK(rows.size() == 1);
    CHECK(rows[0]->fpid == 100606);
    CHECK(rows[0]->has_field(DEVICEINFO_FIELD_MODEL));
    CHECK(rows[0]->has_field(DEVICEINFO_FIELD_MANUFACTURER));
    CHECK(rows[0]->patterns[DEVICEINFO_FIELD_MODEL] == "model=");
    CHECK(rows[0]->patterns[DEVICEINFO_FIELD_MANUFACTURER] == "manufacturer=");
}

TEST_CASE("get_rows_with_values", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100604;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "6a23f14f-e02a-46bd-95d3-e18853083dc3";
    rawfp.service_type = "_printer._tcp.local";
    rawfp.manufacturer_pattern = "usb_MFG=";
    rawfp.manufacturer = "HP";
    rawfp.model_pattern = "usb_MDL=";
    rawfp.model = "LaserJet";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_printer._tcp.local", rows);
    CHECK(rows.size() == 1);
    CHECK(rows[0]->fpid == 100604);
    CHECK(rows[0]->values[DEVICEINFO_FIELD_MANUFACTURER] == "HP");
    CHECK(rows[0]->values[DEVICEINFO_FIELD_MODEL] == "LaserJet");
}

TEST_CASE("get_rows_multiple_same_protocol", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    DeviceInfoRawFingerprint fp1;
    fp1.fpid = 100601;
    fp1.fp_type = 15;
    fp1.fpuuid = "ecd3e238-44e1-4cb3-8383-49d83f4f8d5b";
    fp1.service_type = "_mediaremotetv._tcp.local";
    fp1.model_pattern = "model=";
    processor.push(fp1);

    DeviceInfoRawFingerprint fp2;
    fp2.fpid = 100602;
    fp2.fp_type = 15;
    fp2.fpuuid = "cefa3bb2-eb5f-447e-aa7d-64bda5a49ae5";
    fp2.service_type = "_mediaremotetv._tcp.local";
    fp2.model_pattern = "model=";
    fp2.manufacturer_pattern = "mfg=";
    processor.push(fp2);

    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_mediaremotetv._tcp.local", rows);
    CHECK(rows.size() == 2);
    CHECK(rows[0]->fpid == 100601);
    CHECK(rows[1]->fpid == 100602);
}

TEST_CASE("get_rows_no_patterns_loaded", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    processor.make_mpse(true);
    bool has_pattern = processor.has_pattern();
    CHECK_FALSE(has_pattern);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_airplay._tcp.local", rows);
    CHECK(rows.empty());
}

TEST_CASE("get_rows_with_predefined_values", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100611;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "google-cast-uuid";
    rawfp.service_type = "_googlecast._tcp.local";
    rawfp.model_pattern = "md=";
    rawfp.model = "Chromecast";
    rawfp.manufacturer_pattern = "fn=";
    rawfp.manufacturer = "Google";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_googlecast._tcp.local", rows);
    CHECK(rows.size() == 1);
    CHECK(rows[0]->fpid == 100611);
    CHECK(rows[0]->patterns[DEVICEINFO_FIELD_MODEL] == "md=");
    CHECK(rows[0]->values[DEVICEINFO_FIELD_MODEL] == "Chromecast");
    CHECK(rows[0]->patterns[DEVICEINFO_FIELD_MANUFACTURER] == "fn=");
    CHECK(rows[0]->values[DEVICEINFO_FIELD_MANUFACTURER] == "Google");
}

TEST_CASE("get_rows_mac_address", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100600;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "d827d911-e50e-404f-9f5d-5aa56b580b35";
    rawfp.service_type = "_hap._tcp.local";
    rawfp.manufacturer_pattern = "md=";
    rawfp.manufacturer = "Apple";
    rawfp.mac_addr = "A4:83:E7";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_hap._tcp.local", rows);
    CHECK(rows.size() == 1);
    CHECK(rows[0]->mac_addr_set == true);
    CHECK(rows[0]->mac_addr[0] == 0xA4);
    CHECK(rows[0]->mac_addr[1] == 0x83);
    CHECK(rows[0]->mac_addr[2] == 0xE7);
}

TEST_CASE("set_mac_short_octets", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoRowFingerprint row;
    row.set_mac("a:B:0c:11:22:33");
    CHECK(row.mac_addr_set == true);
    CHECK(row.mac_addr[0] == 0x0A);
    CHECK(row.mac_addr[1] == 0x0B);
    CHECK(row.mac_addr[2] == 0x0C);
}

TEST_CASE("set_mac_malformed_octets", "[rna_fingerprint_deviceinfo]")
{
    // Regression for an uncaught exception on a malformed mac_addr octet
    const char* const malformed[] = { "zz:11:22", "A4::E7", "1ff:11:22", "-1:11:22",
        "0x1:11:22", " A4:83:E7", "A4:83:E7:", "A4:83:E7:zz", "fffffffffffffffffffff:11:22" };

    for ( const char* mac : malformed )
    {
        INFO(mac);
        DeviceInfoRowFingerprint row;
        CHECK_NOTHROW(row.set_mac(mac));
        CHECK(row.mac_addr_set == false);
    }
}

TEST_CASE("push_malformed_mac_keeps_row", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100600;
    rawfp.service_type = "_hap._tcp.local";
    rawfp.manufacturer_pattern = "md=";
    rawfp.mac_addr = "zz:11:22";
    CHECK_NOTHROW(processor.push(rawfp));
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_hap._tcp.local", rows);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0]->fpid == 100600);
    CHECK(rows[0]->mac_addr_set == false);
}

TEST_CASE("get_rows_field_mask", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 100700;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "field-mask-test-uuid";
    rawfp.service_type = "_test._tcp.local";
    rawfp.manufacturer_pattern = "mfg=";
    rawfp.model_pattern = "mdl=";
    rawfp.version_pattern = "os=";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_test._tcp.local", rows);
    CHECK(rows.size() == 1);
    CHECK(rows[0]->has_field(DEVICEINFO_FIELD_MANUFACTURER));
    CHECK(rows[0]->has_field(DEVICEINFO_FIELD_MODEL));
    CHECK(rows[0]->has_field(DEVICEINFO_FIELD_VERSION));
    CHECK_FALSE(rows[0]->has_field(DEVICEINFO_FIELD_DEVICENAME));
    CHECK(rows[0]->field_mask == 0b1011);
}

TEST_CASE("push_oui_lookup_oui", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    bool added = processor.push_oui("Roku, Inc.", {}, { "000D4B", "080581" });
    CHECK(added);
    added = processor.push_oui("Google, Inc.", { "Chromecast", "Google Home Mini" },
        { "001A11", "00F620" });
    CHECK(added);

    bool has_entries = processor.has_oui_entries();
    CHECK(has_entries);

    uint8_t roku_mac[3] = { 0x00, 0x0D, 0x4B };
    const OuiEntry* roku = processor.lookup_oui(roku_mac);
    REQUIRE(roku != nullptr);
    CHECK(roku->vendor == "Roku, Inc.");
    CHECK(roku->aliases.empty());

    uint8_t google_mac[3] = { 0x00, 0xF6, 0x20 };
    const OuiEntry* google = processor.lookup_oui(google_mac);
    REQUIRE(google != nullptr);
    CHECK(google->vendor == "Google, Inc.");
    CHECK(google->aliases.size() == 2);

    uint8_t miss_mac[3] = { 0xFF, 0xFF, 0xFF };
    CHECK(processor.lookup_oui(miss_mac) == nullptr);
}

TEST_CASE("push_oui_no_entries", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    bool has_entries = processor.has_oui_entries();
    CHECK_FALSE(has_entries);

    uint8_t mac[3] = { 0x00, 0x0D, 0x4B };
    CHECK(processor.lookup_oui(mac) == nullptr);
}

TEST_CASE("push_oui_rejects_non_hex", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    bool added = processor.push_oui("Bogus, Inc.", {}, { "ZZZZZZ", "12345", "000D4B123456" });
    CHECK_FALSE(added);
    bool has_entries = processor.has_oui_entries();
    CHECK_FALSE(has_entries);

    added = processor.push_oui("Mixed, Inc.", {}, { "GGGGGG", "000D4B" });
    CHECK(added);
    has_entries = processor.has_oui_entries();
    CHECK(has_entries);

    uint8_t mac[3] = { 0x00, 0x0D, 0x4B };
    const OuiEntry* entry = processor.lookup_oui(mac);
    REQUIRE(entry != nullptr);
    CHECK(entry->vendor == "Mixed, Inc.");
}

TEST_CASE("push_oui_duplicate_oui_first_vendor_wins", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    processor.push_oui("First, Inc.", {}, { "000D4B" });
    processor.push_oui("Second, Inc.", {}, { "000D4B" });

    uint8_t mac[3] = { 0x00, 0x0D, 0x4B };
    const OuiEntry* entry = processor.lookup_oui(mac);
    REQUIRE(entry != nullptr);
    CHECK(entry->vendor == "First, Inc.");
}

TEST_CASE("push_oui_all_duplicates_leaves_lookup_unchanged", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    processor.push_oui("First, Inc.", {}, { "000D4B", "080581" });
    bool added = processor.push_oui("Second, Inc.", {}, { "000D4B", "080581" });
    CHECK_FALSE(added);

    uint8_t mac1[3] = { 0x00, 0x0D, 0x4B };
    const OuiEntry* entry1 = processor.lookup_oui(mac1);
    REQUIRE(entry1 != nullptr);
    CHECK(entry1->vendor == "First, Inc.");

    uint8_t mac2[3] = { 0x08, 0x05, 0x81 };
    const OuiEntry* entry2 = processor.lookup_oui(mac2);
    REQUIRE(entry2 != nullptr);
    CHECK(entry2->vendor == "First, Inc.");
}

TEST_CASE("push_oui_without_fingerprints_has_no_pattern", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    processor.push_oui("Sonos, Inc.", {}, { "48A6B8" });
    processor.make_mpse();

    bool has_entries = processor.has_oui_entries();
    CHECK(has_entries);
    bool has_pattern = processor.has_pattern();
    CHECK_FALSE(has_pattern);
}

TEST_CASE("check_mac_vendor_once_per_call", "[rna_fingerprint_deviceinfo]")
{
    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos, Inc.";

    PegCount match_before = rna_stats.mac_vendor_match;
    PegCount mismatch_before = rna_stats.mac_vendor_mismatch;

    std::vector<std::pair<std::string, std::string>> matching_kvs =
        { { "manufacturer", "Sonos, Inc." }, { "model", "Port" } };
    MacVendorCheck result = check_mac_vendor(nullptr, &oui_entry, matching_kvs, true);
    CHECK(result == MacVendorCheck::MATCH);
    CHECK(rna_stats.mac_vendor_match == match_before + 1);
    CHECK(rna_stats.mac_vendor_mismatch == mismatch_before);

    std::vector<std::pair<std::string, std::string>> mismatching_kvs =
        { { "manufacturer", "Sonos" } };
    result = check_mac_vendor(nullptr, &oui_entry, mismatching_kvs, true);
    CHECK(result == MacVendorCheck::MISMATCH);
    CHECK(rna_stats.mac_vendor_match == match_before + 1);
    CHECK(rna_stats.mac_vendor_mismatch == mismatch_before + 1);

    std::vector<std::pair<std::string, std::string>> no_manufacturer_kvs =
        { { "model", "Port" } };
    result = check_mac_vendor(nullptr, &oui_entry, no_manufacturer_kvs, true);
    CHECK(result == MacVendorCheck::ABSENT);
    CHECK(rna_stats.mac_vendor_match == match_before + 1);
    CHECK(rna_stats.mac_vendor_mismatch == mismatch_before + 1);

    result = check_mac_vendor(nullptr, &oui_entry, mismatching_kvs, false);
    CHECK(result == MacVendorCheck::MISMATCH);
    CHECK(rna_stats.mac_vendor_match == match_before + 1);
    CHECK(rna_stats.mac_vendor_mismatch == mismatch_before + 1);
}

TEST_CASE("push_oui_accepts_lowercase_and_mixed_case", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    processor.push_oui("Sonos", {}, { "48a6b8", "5cAaFd" });

    uint8_t lower_mac[3] = { 0x48, 0xA6, 0xB8 };
    const OuiEntry* entry = processor.lookup_oui(lower_mac);
    REQUIRE(entry != nullptr);
    CHECK(entry->vendor == "Sonos");

    uint8_t mixed_mac[3] = { 0x5C, 0xAA, 0xFD };
    entry = processor.lookup_oui(mixed_mac);
    REQUIRE(entry != nullptr);
    CHECK(entry->vendor == "Sonos");

    processor.push_oui("Other", {}, { "48A6B8" });
    entry = processor.lookup_oui(lower_mac);
    REQUIRE(entry != nullptr);
    CHECK(entry->vendor == "Sonos");
}

TEST_CASE("push_oui_rejects_separators", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;

    processor.push_oui("Sonos", {}, { "48:A6:B8", "48-A6-B8", "48A6B" });
    bool has_entries = processor.has_oui_entries();
    CHECK_FALSE(has_entries);

    uint8_t mac[3] = { 0x48, 0xA6, 0xB8 };
    CHECK(processor.lookup_oui(mac) == nullptr);
}

TEST_CASE("check_mac_vendor_alias_match", "[rna_fingerprint_deviceinfo]")
{
    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";
    oui_entry.aliases = { "SONOS Co., Ltd.", "Sonos Inc.", "Sonos, Inc." };

    PegCount match_before = rna_stats.mac_vendor_match;
    PegCount mismatch_before = rna_stats.mac_vendor_mismatch;

    std::vector<std::pair<std::string, std::string>> kvs =
        { { "manufacturer", "Sonos, Inc." }, { "model", "Port" } };
    MacVendorCheck result = check_mac_vendor(nullptr, &oui_entry, kvs, true);
    CHECK(result == MacVendorCheck::ALIAS_MATCH);
    CHECK(rna_stats.mac_vendor_match == match_before + 1);
    CHECK(rna_stats.mac_vendor_mismatch == mismatch_before);

    kvs = { { "manufacturer", "SONOS Co., Ltd." } };
    result = check_mac_vendor(nullptr, &oui_entry, kvs, false);
    CHECK(result == MacVendorCheck::ALIAS_MATCH);

    kvs = { { "manufacturer", "Sonos" } };
    result = check_mac_vendor(nullptr, &oui_entry, kvs, false);
    CHECK(result == MacVendorCheck::MATCH);
}

TEST_CASE("alias_match_falls_back_to_canonical_vendor", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    DeviceInfoRawFingerprint rawfp;
    rawfp.fpid = 102102;
    rawfp.fp_type = 15;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102102";
    rawfp.service_type = "_airplay._tcp.local";
    rawfp.manufacturer_pattern = "manufacturer=Sonos";
    rawfp.model_pattern = "model=One";
    rawfp.model = "Sonos One";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_airplay._tcp.local", rows);
    REQUIRE(rows.size() == 1);

    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";
    oui_entry.aliases = { "SONOS Co., Ltd." };

    std::vector<std::pair<std::string, std::string>> kvs =
        { { "manufacturer", "SONOS Co., Ltd." }, { "model", "One" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::ALIAS_MATCH);

    std::string extracted_values[DEVICEINFO_FIELD_MAX];
    CHECK_FALSE(match_row_fields(rows[0], kvs, extracted_values));

    std::fill(extracted_values, extracted_values + DEVICEINFO_FIELD_MAX, std::string());
    CHECK(match_row_fields(rows[0], build_mac_vendor_kv_pairs(kvs, &oui_entry), extracted_values));
    CHECK(extracted_values[DEVICEINFO_FIELD_MANUFACTURER] == "Sonos");
    CHECK(extracted_values[DEVICEINFO_FIELD_MODEL] == "Sonos One");
}

TEST_CASE("check_mac_vendor_compare_is_exact", "[rna_fingerprint_deviceinfo]")
{
    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";
    oui_entry.aliases = { "Sonos, Inc.", "LG Display " };

    std::vector<std::pair<std::string, std::string>> kvs;

    kvs = { { "manufacturer", "sonos, inc." } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::MISMATCH);

    kvs = { { "manufacturer", "Sonos Inc." } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::MISMATCH);

    kvs = { { "manufacturer", "LG Display" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::MISMATCH);
    kvs = { { "manufacturer", "LG Display " } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::ALIAS_MATCH);

    kvs = { { "manufacturer", "SONOS" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, kvs, false) == MacVendorCheck::MISMATCH);
}

TEST_CASE("build_mac_vendor_kv_pairs_replace_and_append", "[rna_fingerprint_deviceinfo]")
{
    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";

    std::vector<std::pair<std::string, std::string>> with_mfr =
        { { "model", "Port" }, { "manufacturer", "Acme" }, { "deviceid", "48:A6:B8:2D:56:FC" } };
    auto out = build_mac_vendor_kv_pairs(with_mfr, &oui_entry);
    REQUIRE(out.size() == 3);
    CHECK(out[0] == std::make_pair(std::string("model"), std::string("Port")));
    CHECK(out[1] == std::make_pair(std::string("manufacturer"), std::string("Sonos")));
    CHECK(out[2] == std::make_pair(std::string("deviceid"), std::string("48:A6:B8:2D:56:FC")));
    CHECK(with_mfr[1].second == "Acme");

    std::vector<std::pair<std::string, std::string>> without_mfr = { { "model", "Port" } };
    out = build_mac_vendor_kv_pairs(without_mfr, &oui_entry);
    REQUIRE(out.size() == 2);
    CHECK(out[0] == std::make_pair(std::string("model"), std::string("Port")));
    CHECK(out[1] == std::make_pair(std::string("manufacturer"), std::string("Sonos")));

    std::vector<std::pair<std::string, std::string>> two_mfr =
        { { "manufacturer", "A" }, { "manufacturer", "B" } };
    out = build_mac_vendor_kv_pairs(two_mfr, &oui_entry);
    REQUIRE(out.size() == 2);
    CHECK(out[0].second == "Sonos");
    CHECK(out[1].second == "Sonos");
}

TEST_CASE("any_vendor_row_matches_prefers_reported_manufacturer", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    DeviceInfoRawFingerprint rawfp;
    rawfp.fp_type = 15;
    rawfp.service_type = "_airplay._tcp.local";

    rawfp.fpid = 102201;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102201";
    rawfp.manufacturer_pattern = "manufacturer=Sonos";
    rawfp.model_pattern = "model=One";
    rawfp.model = "One";
    processor.push(rawfp);

    rawfp.fpid = 102202;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102202";
    rawfp.manufacturer_pattern = "manufacturer=SONOS Co";
    rawfp.model_pattern = "model=One SL";
    rawfp.model = "One SL";
    processor.push(rawfp);

    rawfp.fpid = 102203;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102203";
    rawfp.manufacturer_pattern = "manufacturer=Apple";
    rawfp.model_pattern = "model=";
    rawfp.model.clear();
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_airplay._tcp.local", rows);
    REQUIRE(rows.size() == 3);

    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";
    oui_entry.aliases = { "SONOS Co., Ltd." };

    std::string extracted_values[DEVICEINFO_FIELD_MAX];

    std::vector<std::pair<std::string, std::string>> alias_kvs =
        { { "manufacturer", "SONOS Co., Ltd." }, { "model", "One SL" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, alias_kvs, false) == MacVendorCheck::ALIAS_MATCH);
    CHECK(true == any_vendor_row_matches(rows, alias_kvs));
    CHECK_FALSE(match_row_fields(rows[0], alias_kvs, extracted_values));
    CHECK(match_row_fields(rows[1], alias_kvs, extracted_values));

    std::vector<std::pair<std::string, std::string>> mismatch_kvs =
        { { "manufacturer", "Apple" }, { "model", "AppleTV" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, mismatch_kvs, false) == MacVendorCheck::MISMATCH);
    CHECK(true == any_vendor_row_matches(rows, mismatch_kvs));

    std::vector<std::pair<std::string, std::string>> unknown_kvs =
        { { "manufacturer", "Acme" }, { "model", "One" } };
    CHECK(check_mac_vendor(nullptr, &oui_entry, unknown_kvs, false) == MacVendorCheck::MISMATCH);
    CHECK(false == any_vendor_row_matches(rows, unknown_kvs));
    CHECK(true == any_vendor_row_matches(rows, build_mac_vendor_kv_pairs(unknown_kvs, &oui_entry)));
}

TEST_CASE("generic_rows_do_not_suppress_mac_vendor_fallback", "[rna_fingerprint_deviceinfo]")
{
    DeviceInfoFpProcessor processor;
    DeviceInfoRawFingerprint rawfp;
    rawfp.fp_type = 15;
    rawfp.service_type = "_airplay._tcp.local";

    rawfp.fpid = 102301;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102301";
    rawfp.model_pattern = "model=One";
    processor.push(rawfp);

    rawfp.fpid = 102302;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102302";
    rawfp.manufacturer_pattern = "manufacturer=";
    rawfp.model_pattern = "model=";
    processor.push(rawfp);

    rawfp.fpid = 102303;
    rawfp.fpuuid = "00000000-0000-0000-0000-000000102303";
    rawfp.manufacturer_pattern = "manufacturer=Sonos";
    rawfp.model_pattern = "model=One";
    rawfp.model = "Sonos One";
    processor.push(rawfp);
    processor.make_mpse(true);

    std::vector<const DeviceInfoRowFingerprint*> rows;
    processor.get_rows("_airplay._tcp.local", rows);
    REQUIRE(rows.size() == 3);

    OuiEntry oui_entry;
    oui_entry.vendor = "Sonos";

    std::string extracted_values[DEVICEINFO_FIELD_MAX];

    std::vector<std::pair<std::string, std::string>> unknown_kvs =
        { { "manufacturer", "Acme" }, { "model", "One" } };
    CHECK(match_row_fields(rows[0], unknown_kvs, extracted_values));
    CHECK(match_row_fields(rows[1], unknown_kvs, extracted_values));
    CHECK(false == any_vendor_row_matches(rows, unknown_kvs));

    std::vector<std::pair<std::string, std::string>> mac_kvs =
        build_mac_vendor_kv_pairs(unknown_kvs, &oui_entry);
    std::fill(extracted_values, extracted_values + DEVICEINFO_FIELD_MAX, std::string());
    CHECK(match_row_fields(rows[2], mac_kvs, extracted_values));
    CHECK(extracted_values[DEVICEINFO_FIELD_MODEL] == "Sonos One");

    std::vector<std::pair<std::string, std::string>> absent_kvs = { { "model", "One" } };
    CHECK(match_row_fields(rows[0], absent_kvs, extracted_values));
    CHECK(false == any_vendor_row_matches(rows, absent_kvs));
    CHECK(match_row_fields(rows[2], build_mac_vendor_kv_pairs(absent_kvs, &oui_entry), extracted_values));
}

#endif
