//--------------------------------------------------------------------------
// Copyright (C) 2020-2026 Cisco and/or its affiliates. All rights reserved.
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
// distill_verdict_stubs.h author Ron Dempster <rdempste@cisco.com>

#include <cstring>

#include "detection/context_switcher.h"
#include "detection/detection_buf.h"
#include "detection/detection_engine.h"
#include "detection/ips_context.h"
#include "detection/tag.h"
#include "file_api/file_capture.h"
#include "file_api/file_service.h"
#include "filters/detection_filter.h"
#include "filters/rate_filter.h"
#include "filters/sfrf.h"
#include "filters/sfthreshold.h"
#include "flow/flow_control.h"
#include "flow/ha.h"
#include "framework/data_bus.h"
#include "latency/packet_latency.h"
#include "latency/rule_latency.h"
#include "log/messages.h"
#include "managers/action_manager.h"
#include "managers/codec_manager.h"
#include "managers/connector_manager.h"
#include "managers/event_manager.h"
#include "managers/inspector_manager.h"
#include "managers/ips_manager.h"
#include "managers/module_manager.h"
#include "managers/trace_logger_manager.h"
#include "managers/plugin_manager.h"
#include "main.h"
#include "main/analyzer.h"
#include "main/oops_handler.h"
#include "main/policy.h"
#include "main/snort_config.h"
#include "main/swapper.h"
#include "main/thread_config.h"
#include "memory/memory_cap.h"
#include "packet_io/active.h"
#include "packet_io/packet_tracer.h"
#include "packet_io/sfdaq.h"
#include "packet_io/sfdaq_instance.h"
#include "packet_io/sfdaq_module.h"
#include "profiler/profiler_impl.h"
#include "profiler/time_profiler_defs.h"
#include "protocols/packet.h"
#include "protocols/packet_manager.h"
#include "side_channel/side_channel.h"
#include "stream/stream.h"
#include "target_based/host_attributes.h"
#include "time/packet_time.h"
#include "trace/trace_api.h"
#include "utils/dnet_header.h"
#include "utils/stats.h"

THREAD_LOCAL DAQStats daq_stats;
THREAD_LOCAL bool RuleContext::enabled = false;
THREAD_LOCAL bool snort::TimeProfilerStats::enabled;
THREAD_LOCAL snort::PacketTracer* snort::PacketTracer::s_pkt_trace;
THREAD_LOCAL class FlowControl* flow_con;
THREAD_LOCAL const snort::Trace* snort_trace = nullptr;

void Profiler::start() { }
void Profiler::stop(uint64_t) { }
void Profiler::consolidate_stats(snort::ProfilerType) { }
void Swapper::apply(Analyzer&) { }
Swapper::~Swapper() = default;
void OopsHandler::tinit() { }
void OopsHandler::tterm() { }
uint16_t get_run_num() { return 0; }
void set_run_num(uint16_t) { }
void set_instance_id(unsigned) { }
void set_thread_type(SThreadType) { }
void ContextSwitcher::push(snort::IpsContext*) { }
void ContextSwitcher::stop() { }
ContextSwitcher::~ContextSwitcher() = default;
snort::IpsContext* ContextSwitcher::get_context() const { return nullptr; }
void ContextSwitcher::start() { }
void InitTag() { }
void CleanupTag() { }
void RateFilter_Cleanup() { }
void RateFilter_SessionRelease(snort::Flow&) { }
int sfthreshold_alloc(unsigned int, unsigned int) { return -1; }
void sfthreshold_reset() { }
void sfthreshold_free() { }
void EventTrace_Init() { }
void EventTrace_Term() { }
void detection_filter_init(DetectionFilterConfig*) { }
void detection_filter_term() { }
void RuleLatency::tterm() { }
void rule_latency::set_force_enable(bool) { }
void PacketLatency::tterm() { }
void packet_latency::set_force_enable(bool) { }
void ConnectorManager::thread_reinit() { }
void SideChannelManager::thread_init() { }
void SideChannelManager::thread_term() { }
void CodecManager::thread_init() { }
void CodecManager::thread_term() { }
uint8_t CodecManager::get_grinder() { return 0; }
void EventManager::open_outputs() { }
void EventManager::close_outputs() { }
void EventManager::reload_outputs() { }
void PluginManager::thread_init() { }
void PluginManager::thread_reinit(const snort::SnortConfig*) { }
void PluginManager::thread_term(bool) { }
void SFRF_Alloc(unsigned int) { }
void packet_time_update(const struct timeval*) { }
void main_poke(unsigned) { }
void set_default_policy(const snort::SnortConfig*) { }
bool snort_ignore(snort::Packet*) { return false; }
ip_t* ip_open() { return nullptr; }
ip_t* ip_close(ip_t*) { return nullptr; }
ssize_t ip_send(ip_t*, const void*, size_t) { return -1; }
eth_t* eth_open(const char*) { return nullptr; }
eth_t* eth_close(eth_t*) { return nullptr; }
ssize_t eth_send(eth_t*, const void*, size_t) { return -1; }
void HostAttributesManager::initialize() { }
void select_default_policy(const _daq_pkt_hdr&, const snort::SnortConfig*) { }
void select_default_policy(const _daq_flow_stats&, const snort::SnortConfig*) { }

namespace snort
{
static struct timeval s_packet_time = { 0, 0 };
THREAD_LOCAL PacketCount pc;

void packet_gettimeofday(struct timeval* tv) { *tv = s_packet_time; }
MemoryContext::MemoryContext(MemoryTracker&) : saved(nullptr) { }
MemoryContext::~MemoryContext() = default;
Packet::Packet(bool)
{
    std::memset(this, 0, sizeof(*this));
    ip_proto_next = IpProtocol::PROTO_NOT_SET;
    packet_flags = PKT_FROM_CLIENT;
}
Packet::~Packet()  = default;
int Packet::inject() { return 0; }
void DataBus::publish(unsigned, unsigned, Packet*, Flow*) { }
void DataBus::publish(unsigned, unsigned, DataEvent&, Flow*) { }
void DataBus::publish_to_all_network_policies(unsigned int, unsigned int) { }
void InspectorManager::thread_drain_pending_tterm() { }
SFDAQInstance::SFDAQInstance(const char*, unsigned, const SFDAQConfig*) { }
SFDAQInstance::~SFDAQInstance() = default;
void SFDAQInstance::reload() { }
bool SFDAQInstance::start() { return false; }
bool SFDAQInstance::stop() { return false; }
const char* SFDAQInstance::get_error() { return nullptr; }
const char* SFDAQInstance::get_input_spec() const { return nullptr; }
bool SFDAQInstance::interrupt() { return false; }
int SFDAQInstance::inject(DAQ_Msg_h, int, const uint8_t*, uint32_t) { return -1; }
DAQ_RecvStatus SFDAQInstance::receive_messages(unsigned) { return DAQ_RSTAT_ERROR; }
int SFDAQInstance::ioctl(DAQ_IoctlCmd, void*, size_t) { return -4; }
bool SFDAQInstance::can_invoke_inject_drop() const { return false; }
void SFDAQ::set_local_instance(SFDAQInstance*) { }
const char* SFDAQ::verdict_to_string(DAQ_Verdict) { return nullptr; }
bool SFDAQ::forwarding_packet(const DAQ_PktHdr_t*) { return false; }
int SFDAQ::inject(DAQ_Msg_h, int, const uint8_t*, uint32_t) { return -1; }
bool SFDAQ::can_inject() { return false; }
bool SFDAQ::can_inject_raw() { return false; }
bool SFDAQ::can_replace() { return false; }
int SFDAQInstance::set_packet_verdict_reason(DAQ_Msg_h, uint8_t) { return 0; }
DetectionEngine::DetectionEngine() { context = nullptr; }
DetectionEngine::~DetectionEngine() = default;
void DetectionEngine::onload() { }
// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
void DetectionEngine::trace_detection_policy_changes(const IpsPolicy*) { }
void DetectionEngine::thread_init() { }
void DetectionEngine::thread_term() { }
void DetectionEngine::idle() { }
void DetectionEngine::reset() { }
void DetectionEngine::wait_for_context() { }
void DetectionEngine::set_file_data(const DataPointer&) { }
void DetectionEngine::set_file_data(const DataPointer&, uint64_t, bool, bool) { }
void DetectionEngine::clear_replacement() { }
void DetectionEngine::disable_all(Packet*) { }
unsigned get_instance_id() { return 0; }
const SnortConfig* SnortConfig::get_conf() { return nullptr; }
unsigned SnortConfig::get_reload_id() { return 0; }
void PacketTracer::thread_init() { }
void PacketTracer::thread_term() { }
void PacketTracer::log(const char*, ...) { }
void PacketTracer::dump(Packet*) { }
void PacketTracer::daq_dump(Packet*) { }
void PacketTracer::activate(const Packet&) { }
bool PacketTracer::is_active() { return false; }
bool PacketTracer::is_daq_activated() { return false; }
void TraceApi::filter(const Packet&) { }
uint8_t TraceApi::get_constraints_generation() { return 0; }
void TraceApi::thread_init(const TraceConfig*) { }
void TraceApi::thread_term() { }
void TraceApi::thread_reinit(const TraceConfig*) { }
void PacketManager::thread_init() { }
void PacketManager::decode(
    Packet*, const DAQ_PktHdr_t*, const uint8_t*, uint32_t, bool, bool) { }
void PacketManager::encode_update(Packet*) { }
void PacketManager::thread_term() { }
const uint8_t* PacketManager::encode_response(TcpResponse, EncodeFlags, const Packet*, uint32_t&,
    const uint8_t* const, uint32_t) { return nullptr; }
uint16_t PacketManager::encode_get_max_payload(const Packet*) { return 0; }
const uint8_t* PacketManager::encode_reject(UnreachResponse, EncodeFlags, const Packet*, uint32_t&)
{ return nullptr; }
void FileCapture::flush() { }
void FileService::thread_init() { }
void FileService::thread_term() { }
void ErrorMessage(const char*,...) { }
[[noreturn]] void FatalError(const char*,...) { exit(-1); }
void ParseWarning(WarningGroup, const char*, ...) { }
void HighAvailabilityManager::thread_init() { }
void HighAvailabilityManager::thread_reinit() { }
void HighAvailabilityManager::process_receive() { }
void HighAvailabilityManager::thread_term() { }
void HighAvailabilityManager::thread_term_beginning() { }
void HighAvailabilityManager::process_update(Flow*, Packet*) { }
void InspectorManager::thread_init() { }
void InspectorManager::thread_term() { }
void InspectorManager::thread_reinit(const SnortConfig*) { }
void ModuleManager::accumulate(const SnortConfig*, const char*) { }
void ModuleManager::accumulate_module(const char*) { }
void Stream::handle_timeouts(bool) { }
void Stream::purge_flows() { }
bool Stream::set_packet_action_to_hold(Packet*) { return false; }
void Stream::init_active_response(const Packet*, Flow*) { }
void Stream::drop_flow(const Packet* ) { }
void Stream::block_flow(const Packet*) { }
// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
void Stream::daq_log_start() { }
// cppcheck-suppress unusedFunction ; entry point retained for external, conditional, or test use
void Stream::daq_log_end(Packet*) { }
IpsContext::IpsContext(unsigned) { }
NetworkPolicy* get_default_network_policy(const snort::SnortConfig*) { return nullptr; }
NetworkPolicy* get_network_policy() { return nullptr; }
InspectionPolicy* get_inspection_policy() { return nullptr; }
IpsPolicy* get_ips_policy() { return nullptr; }
Flow::Flow() { }
Flow::~Flow() = default;
void FlowStash::reset() { }
bool Flow::handle_allowlist() { return true; }
FlowDataStore::~FlowDataStore() = default;
void ThreadConfig::implement_thread_affinity(SThreadType, unsigned) { }
void ThreadConfig::apply_thread_policy(SThreadType , unsigned ) { }
void ThreadConfig::set_instance_tid(int) { }
void populate_instance_maps() { }
void invalidate_instance_maps() { }
void trace_vprintf(const char*, TraceLevel, const char*, const Packet*, const char*, va_list) { }
void timeline_logf(const Packet*, const char*, ...) { }
}

bool FlowControl::move_to_allowlist(snort::Flow*) { return true; }
void memory::MemoryCap::thread_init() { }
void memory::MemoryCap::thread_term() { }
void memory::MemoryCap::free_space() { }

#ifdef CRASH_MITIGATOR
#include "mitigator/mitigator_module.h"
#include "mitigator/mitigator_action_exception.h"
namespace snort
{
THREAD_LOCAL MitigatorStats mitigator_stats;
bool mitigator_disable() { return false; }
void handle_block_action(Packet*, const MitigationActionException&) { }
void handle_drop_action(Packet*, const MitigationActionException&) { }
void finalize_mitigated_packet(Packet*, const MitigationActionException&) { }
}
#endif
