//--------------------------------------------------------------------------
// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.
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

// modules.cc author Russ Combs <rucombs@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "modules.h"

#include <sys/resource.h>

#include "actions/actions_module.h"
#include "codecs/codec_module.h"
#include "detection/detection_module.h"
#include "detection/fp_config.h"
#include "detection/rules.h"
#include "detection/tag.h"
#include "events/event_queue.h"
#include "file_api/file_policy.h"
#include "file_api/file_service.h"
#include "filters/detection_filter.h"
#include "filters/rate_filter.h"
#include "filters/sfrf.h"
#include "filters/sfthd.h"
#include "filters/sfthreshold.h"
#include "flow/ha_module.h"
#include "framework/module.h"
#include "framework/reload_survivor_subscriptions_impl.h"
#include "hash/hashes.h"
#include "host_tracker/host_tracker_module.h"
#include "host_tracker/host_cache_module.h"
#include "js_norm/js_norm_module.h"
#include "latency/latency_module.h"
#include "log/batched_logger.h"
#include "log/messages.h"
#include "log/num_format.h"
#include "lua/lua.h"
#include "main/snort_module.h"
#include "managers/action_manager.h"
#include "managers/module_manager.h"
#include "managers/plugin_manager.h"
#include "memory/memory_module.h"
#ifdef CRASH_MITIGATOR
#include "mitigator/mitigator_module.h"
#endif
#include "packet_io/active.h"
#include "packet_io/active_counts.h"
#include "packet_io/packet_tracer_module.h"
#include "packet_io/sfdaq_module.h"
#include "parser/config_file.h"
#include "parser/parse_conf.h"
#include "parser/parse_ip.h"
#include "parser/parser.h"
#include "parser/var_dependency.h"
#include "parser/vars.h"
#include "payload_injector/payload_injector_module.h"
#include "profiler/profiler_module.h"
#include "search_engines/pat_stats.h"
#include "side_channel/side_channel_module.h"
#include "sfip/sf_ipvar.h"
#include "stream/stream.h"
#include "target_based/host_attributes.h"
#include "target_based/snort_protocols.h"
#include "trace/trace_module.h"


#include "network_module.h"
#include "snort_config.h"
#include "snort_module.h"
#include "thread_config.h"

using namespace snort;
using namespace std;

//-------------------------------------------------------------------------
// event queue module
//-------------------------------------------------------------------------

static const Parameter event_queue_params[] =
{
    { "max_queue", Parameter::PT_INT, "1:max32", "8",
      "maximum events to queue" },

    { "log", Parameter::PT_INT, "1:max32", "3",
      "maximum events to log" },

    { "order_events", Parameter::PT_ENUM,
      "priority|content_length", "content_length",
      "criteria for ordering incoming events" },

    { "process_all_events", Parameter::PT_BOOL, nullptr, "false",
      "process just first action group or all action groups" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define event_queue_help \
    "configure event queue parameters"

class EventQueueModule : public Module
{
public:
    EventQueueModule() : Module("event_queue", event_queue_help, event_queue_params) { }
    bool set(const char*, Value&, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    Usage get_usage() const override
    { return CONTEXT; }
};

bool EventQueueModule::set(const char*, Value& v, SnortConfig* sc)
{
    EventQueueConfig* eq = sc->event_queue_config;

    if ( v.is("max_queue") )
        eq->max_events = v.get_uint32();

    else if ( v.is("log") )
        eq->log_events = v.get_uint32();

    else if ( v.is("order_events") )
    {
        if ( v.get_uint8() )
            eq->order = SNORT_EVENTQ_CONTENT_LEN;
        else
            eq->order = SNORT_EVENTQ_PRIORITY;
    }
    else if ( v.is("process_all_events") )
        eq->process_all_events = v.get_bool();

    return true;
}

bool EventQueueModule::end(const char*, int, SnortConfig* sc)
{
    EventQueueConfig* eq = sc->event_queue_config;

    if ( eq->max_events < eq->log_events )
        eq->max_events = eq->log_events;

    return true;
}

//-------------------------------------------------------------------------
// search engine module
//-------------------------------------------------------------------------

function<const char*()> get_search_methods = []()
{ return PluginManager::get_available_plugins(PT_SEARCH_ENGINE); };

static const Parameter search_engine_params[] =
{
    { "bleedover_port_limit", Parameter::PT_INT, "1:max32", "1024",
      "maximum ports in rule before demotion to any-any port group" },

    { "bleedover_warnings_enabled", Parameter::PT_BOOL, nullptr, "false",
      "print warning if a rule is demoted to any-any port group" },

    { "enable_single_rule_group", Parameter::PT_BOOL, nullptr, "false",
      "put all rules into one group" },

    { "debug", Parameter::PT_BOOL, nullptr, "false",
      "print verbose fast pattern info" },

    { "debug_print_nocontent_rule_tests", Parameter::PT_BOOL, nullptr, "false",
      "print rule group info during packet evaluation" },

    { "debug_print_rule_group_build_details", Parameter::PT_BOOL, nullptr, "false",
      "print rule group info during compilation" },

    { "debug_print_rule_groups_uncompiled", Parameter::PT_BOOL, nullptr, "false",
      "prints uncompiled rule group information" },

    { "debug_print_rule_groups_compiled", Parameter::PT_BOOL, nullptr, "false",
      "prints compiled rule group information" },

    { "max_pattern_len", Parameter::PT_INT, "0:max32", "0",
      "truncate patterns when compiling into state machine (0 means no maximum)" },

    { "max_queue_events", Parameter::PT_INT, "2:100", "5",  // upper bound is MAX_EVENT_MATCH
      "maximum number of matching fast pattern states to queue per packet" },

    { "detect_raw_tcp", Parameter::PT_BOOL, nullptr, "false",
      "detect on TCP payload before reassembly" },

    { "search_method", Parameter::PT_DYNAMIC, (void*)&get_search_methods, "ac_bnfa",
      "set fast pattern algorithm - choose available search engine" },

    { "offload_search_method", Parameter::PT_DYNAMIC, (void*)&get_search_methods, nullptr,
#ifdef ENABLE_DETECTION_OFFLOAD
      "set fast pattern offload algorithm - choose available search engine" },
#else
      "detection offload is disabled (no-op): formerly the fast pattern offload algorithm" },
#endif

#ifdef HAVE_HYPERSCAN
    { "rule_db_dir", Parameter::PT_STRING, nullptr, nullptr,
      "directory for reading / writing rule group databases" },
#endif

    { "split_any_any", Parameter::PT_BOOL, nullptr, "true",
      "evaluate any-any rules separately to save memory" },

    { "queue_limit", Parameter::PT_INT, "0:max32", "0",
      "maximum number of fast pattern matches to queue per packet (0 is unlimited)" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define search_engine_help \
    "configure fast pattern matcher"

namespace snort
{
THREAD_LOCAL PatMatQStat pmqs;
}

const PegInfo mpse_pegs[] =
{
    { CountType::MAX, "max_queued", "maximum fast pattern matches queued for further evaluation" },
    { CountType::SUM, "total_flushed", "total fast pattern matches processed" },
    { CountType::SUM, "total_inserts", "total fast pattern hits" },
    { CountType::SUM, "total_overruns", "fast pattern matches discarded due to overflow" },
    { CountType::SUM, "total_unique", "total unique fast pattern hits" },
    { CountType::SUM, "non_qualified_events", "total non-qualified events" },
    { CountType::SUM, "qualified_events", "total qualified events" },
    { CountType::END, nullptr, nullptr }
};

class SearchEngineModule : public Module
{
public:
    SearchEngineModule() : Module("search_engine", search_engine_help, search_engine_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    const PegInfo* get_pegs() const override
    { return mpse_pegs; }

    PegCount* get_counts() const override
    { return (PegCount*)&pmqs; }

    Usage get_usage() const override
    { return GLOBAL; }
};

bool SearchEngineModule::set(const char*, Value& v, SnortConfig* sc)
{
    FastPatternConfig* fp = sc->fast_pattern_config;

    if ( v.is("bleedover_port_limit") )
        fp->set_bleed_over_port_limit(v.get_uint32());

    else if ( v.is("bleedover_warnings_enabled") )
    {
        if ( v.get_bool() )
            fp->set_bleed_over_warnings();  // FIXIT-L these should take arg
    }
    else if ( v.is("enable_single_rule_group") )
    {
        if ( v.get_bool() )
            fp->set_single_rule_group();
    }
    else if ( v.is("debug") )
    {
        if ( v.get_bool() )
            fp->set_debug_mode();
    }
    else if ( v.is("debug_print_nocontent_rule_tests") )
    {
        if ( v.get_bool() )
            fp->set_debug_print_nc_rules();
    }
    else if ( v.is("debug_print_rule_group_build_details") )
    {
        if ( v.get_bool() )
            fp->set_debug_print_rule_group_build_details();
    }
    else if ( v.is("debug_print_rule_groups_uncompiled") )
    {
        if ( v.get_bool() )
            fp->set_debug_print_rule_groups_uncompiled();
    }
    else if ( v.is("debug_print_rule_groups_compiled") )
    {
        if ( v.get_bool() )
            fp->set_debug_print_rule_groups_compiled();
    }
    else if ( v.is("max_pattern_len") )
        fp->set_max_pattern_len(v.get_uint32());

    else if ( v.is("max_queue_events") )
        fp->set_max_queue_events(v.get_uint8());

    else if ( v.is("detect_raw_tcp") )
        fp->set_stream_insert(v.get_bool());

#ifdef HAVE_HYPERSCAN
    else if ( v.is("rule_db_dir") )
        fp->set_rule_db_dir(v.get_string());
#endif

    else if ( v.is("search_method") )
    {
        if ( !fp->set_search_method(v.get_string()) )
            return false;
    }
    else if ( v.is("offload_search_method") )
    {
#ifdef ENABLE_DETECTION_OFFLOAD
        if ( !fp->set_offload_search_method(v.get_string()) )
            return false;
#else
        ParseWarning(WARN_CONF, "search_engine.offload_search_method is deprecated and has no effect");
#endif
    }

    else if ( v.is("split_any_any") )
        fp->set_split_any_any(v.get_bool());

    else if ( v.is("queue_limit") )
        fp->set_queue_limit(v.get_uint32());

    return true;
}

//-------------------------------------------------------------------------
// classification module
//-------------------------------------------------------------------------
// FIXIT-L signature.{h,cc} has type and name confused
// the keys here make more sense

#define classifications_help \
    "define rule categories with priority"

static const Parameter classification_params[] =
{
    { "name", Parameter::PT_STRING, nullptr, nullptr,
      "name used with classtype rule option" },

    { "priority", Parameter::PT_INT, "0:max32", "1",
      "default priority for class" },

    { "text", Parameter::PT_STRING, nullptr, nullptr,
      "description of class" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

class ClassificationsModule : public Module
{
public:
    ClassificationsModule() :
        Module("classifications", classifications_help, classification_params, true) { }

    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }

private:
    string name;
    string text;
    unsigned priority = 0;
};

bool ClassificationsModule::begin(const char*, int, SnortConfig*)
{
    name.erase();
    text.erase();
    priority = 1;
    return true;
}

bool ClassificationsModule::end(const char*, int idx, SnortConfig* sc)
{
    if ( idx )
        add_classification(sc, name.c_str(), text.c_str(), priority);
    return true;
}

bool ClassificationsModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("name") )
        name = v.get_string();

    else if ( v.is("priority") )
        priority = v.get_uint32();

    else if ( v.is("text") )
        text = v.get_string();

    return true;
}

//-------------------------------------------------------------------------
// multiprocess data bus module
//-------------------------------------------------------------------------

static const Parameter mp_data_bus_params[] =
{
    { "max_eventq_size", Parameter::PT_INT, "100:65535", "4096",
      "maximum events to queue" },

    { "transport", Parameter::PT_STRING, nullptr, nullptr,
      "transport to use for inter-process communication" },

    { "debug", Parameter::PT_BOOL, nullptr, "false",
      "enable debugging" },
#ifdef REG_TEST
    { "hold_events", Parameter::PT_BOOL, nullptr, "false",
      "hold events from publishing" },
#endif

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static int dump_mp_stats(lua_State* L)
{
    if (!L)
        return 0;

    ControlConn* ctrlconn = ControlConn::query_from_lua(L);

    auto mod_name = luaL_optstring(L, 1, nullptr);

    if (mod_name and strlen(mod_name) == 0)
        mod_name = nullptr;

    if(SnortConfig::get_conf()->mp_dbus)
        SnortConfig::get_conf()->mp_dbus->dump_stats(ctrlconn, mod_name);

    return 0;
}

static int dump_mp_events(lua_State* L)
{
    if (!L)
        return 0;

    ControlConn* ctrlconn = ControlConn::query_from_lua(L);

    auto mod_name = luaL_optstring(L, 1, nullptr);

    if (mod_name and strlen(mod_name) == 0)
        mod_name = nullptr;

    if(SnortConfig::get_conf()->mp_dbus)
        SnortConfig::get_conf()->mp_dbus->dump_events(ctrlconn, mod_name);

    return 0;
}

// cppcheck-suppress constParameterCallback
static int show_mp_channel_status(lua_State* L)
{
    ControlConn* ctrlconn = ControlConn::query_from_lua(L);

    if(SnortConfig::get_conf()->mp_dbus)
        SnortConfig::get_conf()->mp_dbus->show_channel_status(ctrlconn);

    return 0;
}

static int enable_debug(lua_State*)
{
    if(SnortConfig::get_conf()->mp_dbus)
        SnortConfig::get_conf()->mp_dbus->set_debug_enabled(true);

    return 0;
}

static int disable_debug(lua_State*)
{
    if(SnortConfig::get_conf()->mp_dbus)
        SnortConfig::get_conf()->mp_dbus->set_debug_enabled(false);

    return 0;
}

static const Command mp_dbus_cmds[] =
{
    {"enable", enable_debug, nullptr, "enable multiprocess data bus debugging"},
    {"disable", disable_debug, nullptr, "disable multiprocess data bus debugging"},
    { "dump_stats", dump_mp_stats, nullptr, "dump multiprocess data bus statistics" },
    { "dump_events", dump_mp_events, nullptr, "dump multiprocess data bus events" },
    { "show_channel_status", show_mp_channel_status, nullptr, "show multiprocess data bus channel status" },
    {nullptr, nullptr, nullptr, nullptr}
};

#define mp_data_bus_help \
    "configure multiprocess data bus"

class MPDataBusModule : public Module
{
public:
    MPDataBusModule() :
        Module("mp_data_bus", mp_data_bus_help, mp_data_bus_params) { }

    bool set(const char*, Value&, SnortConfig*) override;
    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    bool begin(const char*, int, SnortConfig*) override;
    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    bool end(const char*, int, SnortConfig*) override;
    const Command* get_commands() const override;
    const PegInfo* get_pegs() const override;
    PegCount* get_counts() const override;
    void reset_stats() override;
    void sum_stats(bool dump_stats) override;

    Usage get_usage() const override
    { return GLOBAL; }
};

bool MPDataBusModule::begin(const char*, int, SnortConfig*)
{
    return true;
}

bool MPDataBusModule::end(const char*, int, SnortConfig*)
{
    return true;
}

bool MPDataBusModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("max_eventq_size") )
    {
        MPDataBus::mp_max_eventq_size = v.get_uint32();
    }
    else if ( v.is("transport") )
    {
        MPDataBus::transport = v.get_string();
    }
    else if ( v.is("debug") )
    {
        MPDataBus::enable_debug = v.get_bool();
    }
#ifdef REG_TEST
    else if ( v.is("hold_events") )
    {
        MPDataBus::hold_events = v.get_bool();
    }
#endif
    else
    {
        WarningMessage("MPDataBus: Unknown parameter '%s' in mp_data_bus module\n", v.get_name());
        return false;
    }
    return true;
}

const Command* MPDataBusModule::get_commands() const
{
    return mp_dbus_cmds;
}

const PegInfo* MPDataBusModule::get_pegs() const
{
    return mp_databus_pegs;
}

PegCount* MPDataBusModule::get_counts() const
{
    return const_cast<PegCount*>(counts[get_instance_id()].data());
}

void MPDataBusModule::reset_stats()
{
    if(SnortConfig::get_conf()->mp_dbus)
    {
        SnortConfig::get_conf()->mp_dbus->reset_stats();
    }
    Module::reset_stats();
}

void MPDataBusModule::sum_stats(bool dump_stats)
{
    if (get_instance_id() != 0)
        return;

    if(SnortConfig::get_conf()->mp_dbus)
    {
        auto stats = SnortConfig::get_conf()->mp_dbus->get_stats_copy();
        for (int i = 0; i < get_num_counts(); i++)
        {
            set_peg_count(i, reinterpret_cast<PegCount*>(&stats)[i], dump_stats);
        }
    }
}

//-------------------------------------------------------------------------
// reload_survivor module
//-------------------------------------------------------------------------

#define reload_survivor_help \
    "reload survivor subscription registry statistics"

class ReloadSurvivorSubscriptionsModule : public Module
{
public:
    ReloadSurvivorSubscriptionsModule() :
        Module("reload_survivor", reload_survivor_help) { }

    const PegInfo* get_pegs() const override
    { return snort::rss_pegs; }

    PegCount* get_counts() const override
    { return const_cast<PegCount*>(counts[get_instance_id()].data()); }

    // dump/shutdown path calls prep_counts, not sum_stats(true); snapshot must happen here
    void prep_counts(bool) override
    {
        if (get_instance_id() != 0)
            return;

        snort::rss_stats_to_pegcounts(snort::rss_stats, counts[0].data());
    }

    void reset_stats() override
    {
        snort::rss_stats.reset();
        Module::reset_stats();
    }

    bool global_stats() const override
    { return true; }

    Usage get_usage() const override
    { return GLOBAL; }
};

//-------------------------------------------------------------------------
// reference module
//-------------------------------------------------------------------------

#define reference_help \
    "define reference systems used in rules"

static const Parameter reference_params[] =
{
    { "name", Parameter::PT_STRING, nullptr, nullptr,
      "name used with reference rule option" },

    { "url", Parameter::PT_STRING, nullptr, nullptr,
      "where this reference is defined" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

class ReferencesModule : public Module
{
public:
    ReferencesModule() :
        Module("references", reference_help, reference_params, true) { }

    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }

private:
    string name;
    string url;
};

bool ReferencesModule::begin(const char*, int, SnortConfig*)
{
    name.erase();
    url.erase();
    return true;
}

bool ReferencesModule::end(const char*, int idx, SnortConfig* sc)
{
    if ( idx )
        reference_system_add(sc, name, url.c_str());
    return true;
}

bool ReferencesModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("name") )
        name = v.get_string();

    else if ( v.is("url") )
        url = v.get_string();

    return true;
}

//-------------------------------------------------------------------------
// alerts module
//-------------------------------------------------------------------------
static const Parameter alerts_params[] =
{
    { "alert_with_interface_name", Parameter::PT_BOOL, nullptr, "false",
      "include interface in alert info (fast, full, or syslog only)" },

    { "detection_filter_memcap", Parameter::PT_INT, "0:max32", "1048576",
      "set available MB of memory for detection_filters" },

    { "event_filter_memcap", Parameter::PT_INT, "0:max32", "1048576",
      "set available MB of memory for event_filters" },

    { "log_references", Parameter::PT_BOOL, nullptr, "false",
      "include rule references in alert info (full only)" },

    { "order", Parameter::PT_STRING, nullptr, nullptr,
      "change the order of rule action application" },

    { "rate_filter_memcap", Parameter::PT_INT, "0:max32", "16777216",
      "set available bytes of memory for rate_filters" },

    { "reference_net", Parameter::PT_STRING, nullptr, nullptr,
      "set the CIDR for homenet "
      "(for use with -l or -B, does NOT change $HOME_NET in IDS mode)" },

    { "tunnel_verdicts", Parameter::PT_STRING, nullptr, nullptr,
      "let DAQ handle non-allow verdicts for gtp|teredo|6in4|4in6|4in4|6in6|gre|mpls|vxlan traffic" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define alerts_help \
    "configure alerts"

class AlertsModule : public Module
{
public:
    AlertsModule() : Module("alerts", alerts_help, alerts_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }
};

bool AlertsModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("alert_with_interface_name") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__ALERT_IFACE);

    else if ( v.is("detection_filter_memcap") )
        sc->detection_filter_config->memcap = v.get_uint32();

    else if ( v.is("event_filter_memcap") )
        sc->threshold_config->memcap = v.get_uint32();

    else if ( v.is("log_references") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__ALERT_REFS);

    else if ( v.is("order") )
        sc->rule_order = v.get_string();

    else if ( v.is("rate_filter_memcap") )
        sc->rate_filter_config->memcap = v.get_uint32();

    else if ( v.is("reference_net") )
        return ( sc->homenet.set(v.get_string()) == SFIP_SUCCESS );

    else if ( v.is("tunnel_verdicts") )
        sc->set_tunnel_verdicts(v.get_string());

    return true;
}

//-------------------------------------------------------------------------
// output module
//-------------------------------------------------------------------------

static const Parameter output_event_trace_params[] =
{
    { "max_data", Parameter::PT_INT, "0:65535", "0",
      "maximum amount of packet data to capture" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter output_params[] =
{
    { "dump_chars_only", Parameter::PT_BOOL, nullptr, "false",
      "turns on character dumps (same as -C)" },

    { "dump_payload", Parameter::PT_BOOL, nullptr, "false",
      "dumps application layer (same as -d)" },

    { "dump_payload_verbose", Parameter::PT_BOOL, nullptr, "false",
      "dumps raw packet starting at link layer (same as -X)" },

    { "event_trace", Parameter::PT_TABLE, output_event_trace_params, nullptr,
      "" },

    { "quiet", Parameter::PT_BOOL, nullptr, "false",
      "suppress normal logging on stdout (same as -q)" },

    { "logdir", Parameter::PT_STRING, nullptr, ".",
      "where to put log files (same as -l)" },

    { "show_year", Parameter::PT_BOOL, nullptr, "false",
      "include year in timestamp in the alert and log files (same as -y)" },

    { "tagged_packet_limit", Parameter::PT_INT, "0:max32", "256",
      "maximum number of packets tagged for non-packet metrics" },

    { "thousands_separator", Parameter::PT_ENUM, "none | comma | period", "none",
      "group digits of counts in text output; period also makes the decimal point a comma" },

    { "verbose", Parameter::PT_BOOL, nullptr, "false",
      "be verbose (same as -v)" },

    { "obfuscate", Parameter::PT_BOOL, nullptr, "false",
      "obfuscate the logged IP addresses (same as -O)" },

    { "log_buffered", Parameter::PT_BOOL, nullptr, "true",
      "enable buffered logging for all output" },

#ifdef REG_TEST
    { "wide_hex_dump", Parameter::PT_BOOL, nullptr, "true",
#else
    { "wide_hex_dump", Parameter::PT_BOOL, nullptr, "false",
#endif
      "output 20 bytes per lines instead of 16 when dumping buffers" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define output_help \
    "configure general output parameters"

static const RuleMap output_rules[] =
{
    { TAG_LOG_PKT, "tagged packet" },
    { 0, nullptr }
};

static int enable_log_buffered(lua_State*)
{
    SnortConfig* sc = const_cast<SnortConfig*>(SnortConfig::get_conf());
    if (!(sc->output_flags & OUTPUT_FLAG__LOG_BUFFERED))
    {
        BatchedLogger::BatchedLogManager::init();
        sc->output_flags |= OUTPUT_FLAG__LOG_BUFFERED;
        LogMessage("Buffered logging enabled\n");
    }
    return 0;
}

static int disable_log_buffered(lua_State*)
{
    SnortConfig* sc = const_cast<SnortConfig*>(SnortConfig::get_conf());
    if (sc->output_flags & OUTPUT_FLAG__LOG_BUFFERED)
    {
        // the writer keeps running; drain so this line follows earlier output
        BatchedLogger::BatchedLogManager::flush_and_wait();
        // unbuffered tracer output skips the writer's match-limit check
        BatchedLogger::BatchedLogManager::apply_pending_trace_limit();
        sc->output_flags &= ~OUTPUT_FLAG__LOG_BUFFERED;
        LogMessage("Buffered logging disabled\n");
    }
    return 0;
}

static const Command output_cmds[] =
{
    {"enable_log_buffered", enable_log_buffered, nullptr, "enable buffered logging dynamically"},
    {"disable_log_buffered", disable_log_buffered, nullptr, "disable buffered logging dynamically"},
    {nullptr, nullptr, nullptr, nullptr}
};

class OutputModule : public Module
{
public:
    OutputModule() : Module("output", output_help, output_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }

    unsigned get_gid() const override
    { return GID_TAG; }

    const RuleMap* get_rules() const override
    { return output_rules; }

    const Command* get_commands() const override
    { return output_cmds; }
};

bool OutputModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("dump_chars_only") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__CHAR_DATA);

    else if ( v.is("dump_payload") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__APP_DATA);

    else if ( v.is("dump_payload_verbose") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__VERBOSE_DUMP);

    else if ( v.is("quiet") )
    {
        if ( v.get_bool() )
            SnortConfig::set_log_quiet(true);
    }

    else if ( v.is("logdir") )
        sc->log_dir = v.get_string();

    else if ( v.is("max_data") )
        sc->event_trace_max = v.get_uint16();

    else if ( v.is("show_year") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__INCLUDE_YEAR);

    else if ( v.is("tagged_packet_limit") )
        sc->tagged_packet_limit = v.get_uint32();

    else if ( v.is("thousands_separator") )
    {
        static const char seps[] = { '\0', ',', '.' };
        set_thousands_separator(seps[v.get_uint8()]);
    }

    else if ( v.is("verbose") )
    {
        if ( v.get_bool() )
            SnortConfig::enable_log_verbose();
    }
    else if ( v.is("wide_hex_dump") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__WIDE_HEX);

    else if ( v.is("obfuscate") )
        v.update_mask(sc->output_flags, OUTPUT_FLAG__OBFUSCATE);

    else if ( v.is("log_buffered") )
    {
        if ( v.get_bool() )
            BatchedLogger::BatchedLogManager::init();
        // on reload, packet threads still on the old config may be batching
        else if ( !Snort::is_reloading() )
            BatchedLogger::BatchedLogManager::shutdown();

        v.update_mask(sc->output_flags, OUTPUT_FLAG__LOG_BUFFERED);
    }

    return true;
}

//-------------------------------------------------------------------------
// active module
//-------------------------------------------------------------------------

static const Parameter active_params[] =
{
    { "attempts", Parameter::PT_INT, "0:255", "0",
      "number of TCP packets sent per response (with varying sequence numbers)" },

    { "device", Parameter::PT_STRING, nullptr, nullptr,
      "use 'ip' for network layer responses or 'eth0' etc for link layer" },

    { "dst_mac", Parameter::PT_STRING, nullptr, nullptr,
      "use format '01:23:45:67:89:ab'" },

    { "max_responses", Parameter::PT_INT, "0:255", "0",
      "maximum number of responses" },

    { "min_interval", Parameter::PT_INT, "1:255", "255",
      "minimum number of seconds between responses" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define active_help \
    "configure responses"

static PegInfo active_pegs[]
{
    { CountType::SUM, "injects", "total crafted packets encoded and injected" },
    { CountType::SUM, "failed_injects", "total crafted packet encode + injects that failed" },
    { CountType::SUM, "direct_injects", "total crafted packets directly injected" },
    { CountType::SUM, "failed_direct_injects", "total crafted packet direct injects that failed" },
    { CountType::SUM, "holds_denied", "total number of packet hold requests denied" },
    { CountType::SUM, "holds_canceled", "total number of packet hold requests canceled" },
    { CountType::SUM, "holds_allowed", "total number of packet hold requests allowed" },
    { CountType::END, nullptr, nullptr }
};

class ActiveModule : public Module
{
public:
    ActiveModule() : Module("active", active_help, active_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    const PegInfo* get_pegs() const override
    { return active_pegs; }

    PegCount* get_counts() const override
    { return (PegCount*) get_active_counts(); }

    Usage get_usage() const override
    { return GLOBAL; }
};

bool ActiveModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("attempts") )
        sc->respond_attempts = v.get_uint8();

    else if ( v.is("device") )
        sc->respond_device = v.get_string();

    else if ( v.is("dst_mac") )
        sc->set_dst_mac(v.get_string());

    else if ( v.is("max_responses") )
        sc->max_responses = v.get_uint8();

    else if ( v.is("min_interval") )
        sc->min_interval = v.get_uint8();

    return true;
}

//-------------------------------------------------------------------------
// packets module
//-------------------------------------------------------------------------

static const Parameter packets_params[] =
{
    { "address_space_agnostic", Parameter::PT_BOOL, nullptr, "false",
      "determines whether DAQ address space info is used to track fragments and connections" },

    { "bpf_file", Parameter::PT_STRING, nullptr, nullptr,
      "file with BPF to select traffic for Snort" },

    { "limit", Parameter::PT_INT, "0:max53", "0",
      "maximum number of packets to process before stopping (0 is unlimited)" },

    { "skip", Parameter::PT_INT, "0:max53", "0",
      "number of packets to skip before before processing" },

    { "mpls_agnostic", Parameter::PT_BOOL, nullptr, "true",
      "determines whether MPLS labels are used to track fragments and connections" },

    { "vlan_agnostic", Parameter::PT_BOOL, nullptr, "false",
      "determines whether VLAN tags are used to track fragments and connections" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define packets_help \
    "configure basic packet handling"

class PacketsModule : public Module
{
public:
    PacketsModule() : Module("packets", packets_help, packets_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }
};

bool PacketsModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("address_space_agnostic") )
        sc->asid_agnostic = v.get_bool();

    else if ( v.is("bpf_file") )
        sc->bpf_file = v.get_string();

    else if ( v.is("limit") )
        sc->pkt_cnt = v.get_uint64();

    else if ( v.is("mpls_agnostic") )
        sc->mpls_agnostic = v.get_bool();

    else if ( v.is("skip") )
        sc->pkt_skip = v.get_uint64();

    else if ( v.is("vlan_agnostic") )
        sc->vlan_agnostic = v.get_bool();

    return true;
}


//-------------------------------------------------------------------------
// attribute_table module
//-------------------------------------------------------------------------

static const Parameter attribute_table_params[] =
{
    { "hosts_file", Parameter::PT_STRING, nullptr, nullptr,
      "filename to load attribute host table from" },

    { "max_hosts", Parameter::PT_INT, "32:max53", "1024",
      "maximum number of hosts in attribute table" },

    { "segments", Parameter::PT_INT, "1:32", "4",
      "number of segments of hosts attribute table. It must be power of 2." },

    { "max_services_per_host", Parameter::PT_INT, "1:65535", "8",
      "maximum number of services per host entry in attribute table" },

    { "max_metadata_services", Parameter::PT_INT, "1:255", "9",
      "maximum number of services in rule" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

const char* attribute_table_help =
    "configure hosts loading";

class AttributeTableModule : public Module
{
public:
    AttributeTableModule() :
        Module("attribute_table", attribute_table_help, attribute_table_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }
};

bool AttributeTableModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("hosts_file") )
        sc->attribute_hosts_file = std::string(v.get_string());

    else if ( v.is("max_hosts") )
        sc->max_attribute_hosts = v.get_uint32();

    else if ( v.is("segments") )
    {
        auto segments = v.get_uint32();

        if(segments > 32)
            segments = 32;

        if (segments == 0 || (segments & (segments - 1)) != 0)
        {
            uint8_t highestBitSet = 0;
            while (segments >>= 1)
                highestBitSet++;
            segments = 1 << highestBitSet;
            LogMessage("== WARNING: host attribute table segments count is not a power of 2. setting to %d\n", segments);
        }
        sc->segment_count_host = segments;
    }
    else if ( v.is("max_services_per_host") )
        sc->max_attribute_services_per_host = v.get_uint16();

    else if ( v.is("max_metadata_services") )
        sc->max_metadata_services = v.get_uint8();

    return true;
}

//-------------------------------------------------------------------------
// inspection policy module
//-------------------------------------------------------------------------

static const Parameter inspection_params[] =
{
    { "id", Parameter::PT_INT, "1:max53", "1",
      "correlate policy and events with other items in configuration" },

#ifdef HAVE_UUID
    { "uuid", Parameter::PT_STRING, nullptr, nullptr,
      "correlate events by uuid" },
#endif

    // no default - see ips.mode
    { "mode", Parameter::PT_ENUM, "inline | inline-test", nullptr,
      "set policy mode" },

    { "max_aux_ip", Parameter::PT_INT, "-1:127", "16",
      "maximum number of auxiliary IPs per flow to detect and save "
      "(-1 = disable, 0 = detect but don't save, 1+ = save in FIFO manner)" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define inspection_help \
    "configure basic inspection policy parameters"

class InspectionModule : public Module
{
public:
    InspectionModule() : Module("inspection", inspection_help, inspection_params) { }
    bool set(const char*, Value&, SnortConfig*) override;

    Usage get_usage() const override
    { return INSPECT; }
};

bool InspectionModule::set(const char*, Value& v, SnortConfig* sc)
{
    InspectionPolicy* p = get_inspection_policy();

    if ( v.is("id") )
        p->user_policy_id = v.get_uint64();

#ifdef HAVE_UUID
    else if ( v.is("uuid") )
    {
        if(uuid_parse(v.get_string(), p->uuid) != 0)
        {
            ParseError("Invalid Inspection UUID: %s", v.get_string());
            uuid_clear(p->uuid);
        }
    }
#endif

    else if ( v.is("mode") )
    {
        switch ( v.get_uint8() )
        {
            case 0:
                p->policy_mode = POLICY_MODE__INLINE;
                break;
            case 1:
                p->policy_mode = POLICY_MODE__INLINE_TEST;
                break;
            default:
                break;
        }
    }

    else if ( v.is("max_aux_ip") )
        sc->max_aux_ip = v.get_int16();

    return true;
}

//-------------------------------------------------------------------------
// Ips policy module
//-------------------------------------------------------------------------

static const char* get_var_name(const char* fqn)
{
    const char* ptr = strrchr(fqn, '.');
    assert(ptr);
    return ptr + 1;
}

static bool is_action_var_placeholder(const char* fqn)
{
    const char* prefix = "ips.variables.actions.";
    const char* name = strstr(fqn, prefix);

    if ( !name )
        return false;

    name += strlen(prefix);
    const char* name_end = strchr(name, '.');

    const size_t name_len = name_end ? name_end - name : 0;

    return name_len == strlen("$var") and !strncmp(name, "$var", name_len);
}

static const Parameter var_params[] =
{
    { "$var" , Parameter::PT_STRING, nullptr, nullptr,
      "IPS policy variable" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter action_var_react_params[] =
{
    { "page" , Parameter::PT_STRING, nullptr, nullptr,
      "react page file" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter action_var_params[] =
{
    { "react" , Parameter::PT_TABLE, action_var_react_params, nullptr,
      "react action variable" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter action_vars_params[] =
{
    { "$var" , Parameter::PT_TABLE, action_var_params, nullptr,
      "IPS action variable" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter variable_params[] =
{
    { "actions" , Parameter::PT_TABLE, action_vars_params, nullptr,
      "action variables" },

    { "nets" , Parameter::PT_TABLE, var_params, nullptr,
      "net variables" },

    { "paths" , Parameter::PT_TABLE, var_params, nullptr,
      "path variables" },

    { "ports" , Parameter::PT_TABLE, var_params, nullptr,
      "port variables" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter action_map_params[] =
{
    { "replace" , Parameter::PT_STRING, nullptr, nullptr,
      "action you want to change" },

    { "with" , Parameter::PT_STRING, nullptr, nullptr,
      "action you want to use instead" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter ips_params[] =
{
    { "action_map", Parameter::PT_LIST, action_map_params, nullptr,
      "change actions like block to alert (applied after action_override)" },

    { "action_override", Parameter::PT_STRING, nullptr, nullptr,
      "use this action for all rules (applied before action_map)" },

    { "default_rule_state", Parameter::PT_ENUM, "no | yes | inherit", "inherit",
      "enable or disable ips rules" },

    { "enable_builtin_rules", Parameter::PT_BOOL, nullptr, "false",
      "enable events from builtin rules w/o stubs" },

    { "id", Parameter::PT_INT, "1:max53", "1",
      "correlate unified2 events with configuration" },

    { "include", Parameter::PT_STRING, nullptr, nullptr,
      "snort rules and includes" },

    // no default here; default behavior controlled by -Q; set this to override -Q for policy
    // inline default causes a warning w/o -Q (but works correctly)
    // inline-test default can't be overridden by -Q (also correct but usually undesirable)
    { "mode", Parameter::PT_ENUM, "tap | inline | inline-test", nullptr,
      "set policy mode" },

    { "obfuscate_pii", Parameter::PT_BOOL, nullptr, "true",
      "mask all but the last 4 characters of credit card, SSN, phone number, and email" },

    { "rules", Parameter::PT_STRING, nullptr, nullptr,
      "snort rules and includes (may contain states too)" },

    { "states", Parameter::PT_STRING, nullptr, nullptr,
      "snort rule states and includes (may contain rules too)" },

#ifdef HAVE_UUID
    { "uuid", Parameter::PT_STRING, nullptr, "00000000-0000-0000-0000-000000000000",
      "IPS policy uuid" },
#endif

    { "variables", Parameter::PT_TABLE, variable_params, nullptr,
      "defines IPS policy variables" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define ips_help \
    "configure IPS rule processing"

class IpsModule : public Module
{
public:
    IpsModule() : Module("ips", ips_help, ips_params) { }
    bool set(const char*, Value&, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;
    bool matches(const char*, std::string&) override;

    Usage get_usage() const override
    { return DETECT; }

private:
    std::string replace;
    std::string with;
    std::string action_var;
    std::string action_var_page;
};

bool IpsModule::matches(const char*, std::string&)
{ return true; }

bool IpsModule::set(const char* fqn, Value& v, SnortConfig*)
{
    IpsPolicy* p = get_ips_policy();

    if ( v.is("action_override") )
        p->action_override = v.get_string();

    else if ( v.is("default_rule_state") )
        p->default_rule_state = (IpsPolicy::Enable)v.get_uint8();

    else if ( v.is("enable_builtin_rules") )
        p->enable_builtin_rules = v.get_bool();

    else if ( v.is("id") )
        p->user_policy_id = v.get_uint64();

    else if ( v.is("include") )
        p->include = v.get_string();

    else if ( v.is("mode") )
        p->policy_mode = (PolicyMode)v.get_uint8();

    else if ( v.is("obfuscate_pii") )
        p->obfuscate_pii = v.get_bool();

    else if ( v.is("replace") )
        replace = v.get_string();

    else if ( v.is("rules") )
        p->rules += v.get_string();

    else if ( v.is("states") )
        p->states += v.get_string();

#ifdef HAVE_UUID
    else if ( v.is("uuid") )
    {
        if(uuid_parse(v.get_string(), p->uuid) != 0)
        {
            ParseError("Invalid IPS UUID: %s", v.get_string());
            uuid_clear(p->uuid);
        }
    }
#endif

    // FIXIT-M should only need one table with dynamically typed vars
    else if ( strstr(fqn, "variables.nets.") )
        ParseIpVar(get_var_name(fqn), v.get_string());

    else if ( strstr(fqn, "variables.paths.") )
        ParsePathVar(get_var_name(fqn), v.get_string());

    else if ( strstr(fqn, "variables.ports.") )
        ParsePortVar(get_var_name(fqn), v.get_string());

    else if ( strstr(fqn, "variables.actions.") and v.is("page") )
    {
        const char* prefix = "variables.actions.";
        const char* name = strstr(fqn, prefix);
        name += strlen(prefix);

        const char* name_end = strchr(name, '.');
        if ( !name_end )
        {
            ParseError("invalid IPS action variable '%s'", fqn);
            return false;
        }

        action_var.assign(name, name_end - name);
        action_var_page = v.get_string();
    }

    else if ( v.is("with") )
        with = v.get_string();

    return true;
}

bool IpsModule::end(const char* fqn, int idx, SnortConfig* sc)
{
    if ( idx and !strcmp(fqn, "ips.action_map") )
    {
        if ( replace.empty() or with.empty() )
        {
            ParseError("%s - must set both replace and with", fqn);
            return false;
        }

        IpsPolicy* p = get_ips_policy();
        p->action_map[replace] = with;

        replace.clear();
        with.clear();
    }
    else if (!idx and !strcmp(fqn, "ips"))
    {
        IpsPolicy* p = get_ips_policy();
        p->includer = ModuleManager::get_includer("ips");
        sc->policy_map->set_user_ips(p);
    }
    else if (!idx and !strcmp(fqn, "ips.variables.nets"))
        resolve_nets();
    else if (!idx and !strcmp(fqn, "ips.variables.ports"))
        resolve_ports();
    else if (!idx and strstr(fqn, "ips.variables.actions.") and strstr(fqn, ".react"))
    {
        if ( action_var.empty() or action_var_page.empty() )
        {
            if ( is_action_var_placeholder(fqn) )
                return true;

            ParseError("%s - must set react.page", fqn);
            return false;
        }

        IpsPolicy* policy = get_ips_policy();
        if ( !policy->has_action_variable_capacity() )
        {
            ParseError("too many IPS action variables");
            return false;
        }

        if ( policy->has_action_variable(action_var) )
        {
            ParseError("duplicate IPS action variable '%s'", action_var.c_str());
            return false;
        }

        IpsAction* action = ActionManager::instantiate_action_with_param("react", "page",
            action_var_page.c_str(), sc);
        if ( !action )
            return false;

        policy->commit_action_variable(action_var, "react", action);

        action_var.clear();
        action_var_page.clear();
    }

    return true;
}

//-------------------------------------------------------------------------
// process module
//-------------------------------------------------------------------------

static const Parameter thread_pinning_params[] =
{
    { "cpuset", Parameter::PT_STRING, nullptr, nullptr,
      "pin the associated thread to this cpuset" },

    { "thread", Parameter::PT_INT, "0:65535", nullptr,
      "set cpu affinity for the <cur_thread_num> thread that runs" },

    { "type", Parameter::PT_ENUM, "other|packet|main", nullptr,
      "define which threads will have specified affinity, by their type" },

    { "name", Parameter::PT_STRING, nullptr, nullptr,
      "define which threads will have specified affinity, by thread name" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter process_params[] =
{
    { "chroot", Parameter::PT_STRING, nullptr, nullptr,
      "set chroot directory (same as -t)" },

    { "threads", Parameter::PT_LIST, thread_pinning_params, nullptr,
      "thread pinning parameters" },

    { "daemon", Parameter::PT_BOOL, nullptr, "false",
      "fork as a daemon (same as -D)" },

    { "dirty_pig", Parameter::PT_BOOL, nullptr, "false",
      "shutdown without internal cleanup" },

    { "set_gid", Parameter::PT_STRING, nullptr, nullptr,
      "set group ID (same as -g)" },

    { "set_uid", Parameter::PT_STRING, nullptr, nullptr,
      "set user ID (same as -u)" },

    { "umask", Parameter::PT_INT, "0x000:0x1FF", nullptr,
      "set process umask (same as -m)" },

    { "utc", Parameter::PT_BOOL, nullptr, "false",
      "use UTC instead of local time for timestamps" },

    { "watchdog_timer", Parameter::PT_INT, "0:60", "0",
      "watchdog timer for packet threads (seconds, 0 to disable)" },

    { "watchdog_min_thread_count", Parameter::PT_INT, "1:65535", "1",
      "minimum unresponsive threads for watchdog to trigger" },

    { "numa_memory_policy", Parameter::PT_STRING, nullptr, "preferred",
        "set default|preferred|bind|local memory policy for NUMA" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define process_help \
    "configure basic process setup"

class ProcessModule : public Module
{
public:
    ProcessModule() : Module("process", process_help, process_params) { }
    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    Usage get_usage() const override
    { return GLOBAL; }

private:
    int thread = 0;
    CpuSet* cpuset = nullptr;
    string type;
    string name;
};

bool ProcessModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( v.is("daemon") )
    {
        if ( v.get_bool() )  // FIXIT-M fix cmd line vs conf conflicts
            sc->set_daemon(true);
    }
    else if ( v.is("chroot") )
        sc->set_chroot_dir(v.get_string());

    else if ( v.is("dirty_pig") )
        sc->set_dirty_pig(v.get_bool());

    else if ( v.is("set_gid") )
        sc->set_gid(v.get_string());

    else if ( v.is("set_uid") )
        sc->set_uid(v.get_string());

    else if ( v.is("umask") )
        sc->set_umask(v.get_uint32());

    else if ( v.is("utc") )
        sc->set_utc(v.get_bool());

    else if (v.is("cpuset"))
    {
        if (!(cpuset = ThreadConfig::validate_cpuset_string(v.get_string())))
            return false;
    }

    else if (v.is("thread"))
        thread = v.get_uint16();

    else if (v.is("type"))
        type = v.get_string();

    else if (v.is("name"))
        name = v.get_string();

    else if ( v.is("watchdog_timer") )
        sc->set_watchdog(v.get_uint16());

    else if ( v.is("watchdog_min_thread_count") )
        sc->set_watchdog_min_thread_count(v.get_uint16());

#ifdef HAVE_NUMA
    else if ( v.is("numa_memory_policy") )
        sc->thread_config->set_numa_mempolicy(v.get_string());
#endif

    return true;
}

bool ProcessModule::begin(const char*, int, SnortConfig*)
{
    thread = -1;
    cpuset = nullptr;
    type.clear();
    name.clear();
    return true;
}

bool ProcessModule::end(const char* fqn, int idx, SnortConfig* sc)
{
    if ( !idx )
        return true;

    if (!strcmp(fqn, "process.threads"))
    {
        if (!cpuset)
        {
            ParseError("%s - no cpuset specified", fqn);
            return false;
        }

        if (thread >= 0)
        {
            // Packet thread affinity.
            if ( !(name.empty() && (type.empty() || type == "packet")) )
            {
                ParseError("%s - type or name specified for thread %d", fqn, thread);
                ThreadConfig::destroy_cpuset(cpuset);
                return false;
            }

            // Thread type is implicitly "packet".
            sc->thread_config->set_thread_affinity(STHREAD_TYPE_PACKET, thread, cpuset);
        }

        else if (!type.empty() && name.empty())
        {
            // Type-based affinity: main, or other.
            thread = ThreadConfig::DEFAULT_THREAD_ID;
            if (type == "main")
                sc->thread_config->set_thread_affinity(STHREAD_TYPE_MAIN, thread, cpuset);
            else if (type == "other")
                sc->thread_config->set_thread_affinity(STHREAD_TYPE_OTHER, thread, cpuset);
            else
            {
                ParseError("%s - bad thread type %s", fqn, type.c_str());
                ThreadConfig::destroy_cpuset(cpuset);
                return false;
            }
        }

        else if (type.empty() && !name.empty())
        {
            // name-based affinity
            sc->thread_config->set_named_thread_affinity(name, cpuset);
        }

        else if (!type.empty() && !name.empty())
        {
            ParseError("%s - can't specify both type and name", fqn);
            ThreadConfig::destroy_cpuset(cpuset);
            return false;
        }

        else
        {
            ParseError("%s - none of thread, type or name specified", fqn);
            ThreadConfig::destroy_cpuset(cpuset);
            return false;
        }
    }

    return true;
}

//-------------------------------------------------------------------------
// suppress module
//-------------------------------------------------------------------------

static const Parameter suppress_params[] =
{
    { "gid", Parameter::PT_INT, "0:8129", "0",
      "rule generator ID" },

    { "sid", Parameter::PT_INT, "0:max32", "0",
      "rule signature ID" },

    { "track", Parameter::PT_ENUM, "by_src | by_dst", nullptr,
      "suppress only matching source or destination addresses" },

    { "ip", Parameter::PT_STRING, nullptr, nullptr,
      "restrict suppression to these addresses according to track" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define suppress_help \
    "configure event suppressions"

class SuppressModule : public Module
{
public:
    SuppressModule() : Module("suppress", suppress_help, suppress_params, true) { }
    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    Usage get_usage() const override
    { return CONTEXT; }

private:
    THDX_STRUCT thdx = {};
};

bool SuppressModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("gid") )
        thdx.gen_id = v.get_uint32();

    else if ( v.is("sid") )
        thdx.sig_id = v.get_uint32();

    else if ( v.is("track") )
        thdx.tracking = v.get_uint8() + 1;

    else if ( v.is("ip") )
        thdx.ip_address = sfip_var_from_string(v.get_string(), "suppress");

    return true;
}

bool SuppressModule::begin(const char*, int, SnortConfig*)
{
    memset(&thdx, 0, sizeof(thdx));
    thdx.type = THD_TYPE_SUPPRESS;
    thdx.priority = THD_PRIORITY_SUPPRESS;
    thdx.tracking = THD_TRK_NONE;
    return true;
}

bool SuppressModule::end(const char*, int idx, SnortConfig* sc)
{
    if ( !idx )
        return true;

    if ( thdx.gen_id == 0 and thdx.sig_id >= 1 )
    {
        ParseError("bad or incomplete gid:sid pair");
        return false;
    }

    if ( ( thdx.tracking == 0 and thdx.ip_address ) or ( thdx.tracking > 0 and !thdx.ip_address ) )
    {
        ParseError("incomplete pair of track and IP");
        return false;
    }

    if ( sfthreshold_create(sc, sc->threshold_config, &thdx, get_network_policy()->policy_id) )
    {
        ParseError("threshold object cannot be created from the given parameters");
        return false;
    }

    return true;
}

//-------------------------------------------------------------------------
// event_filter module
//-------------------------------------------------------------------------

static const Parameter event_filter_params[] =
{
    { "gid", Parameter::PT_INT, "0:8129", "1",
      "rule generator ID" },

    { "sid", Parameter::PT_INT, "0:max32", "1",
      "rule signature ID" },

    { "type", Parameter::PT_ENUM, "limit | threshold | both", nullptr,
      "1st count events | every count events | once after count events" },

    { "track", Parameter::PT_ENUM, "by_src | by_dst", nullptr,
      "filter only matching source or destination addresses" },

    { "count", Parameter::PT_INT, "-1:max31", "0",
      "number of events in interval before tripping; -1 to disable" },

    { "seconds", Parameter::PT_INT, "0:max32", "0",
      "count interval" },

    { "ip", Parameter::PT_STRING, nullptr, nullptr,
      "restrict filter to these addresses according to track" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define event_filter_help \
    "configure thresholding of events"

extern THREAD_LOCAL EventFilterStats event_filter_stats; // in sfthd.cc
const PegInfo event_filter_peg_names[] =
{
    { CountType::SUM, "no_memory_local", "number of times event filter ran out of local memory" },
    { CountType::SUM, "no_memory_global", "number of times event filter ran out of global memory" },
    { CountType::END, nullptr, nullptr }
};

class EventFilterModule : public Module
{
public:
    EventFilterModule() :
        Module("event_filter", event_filter_help, event_filter_params, true) { }
    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    const PegInfo* get_pegs() const override
    {
        return event_filter_peg_names;
    }

    PegCount* get_counts() const override
    {
        return reinterpret_cast<PegCount*>(&event_filter_stats);
    }

    // cppcheck-suppress uselessOverride ; override retained to document the derived interface contract
    Usage get_usage() const override
    { return CONTEXT; }

private:
    THDX_STRUCT thdx = {};
};

bool EventFilterModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("gid") )
        thdx.gen_id = v.get_uint32();

    else if ( v.is("sid") )
        thdx.sig_id = v.get_uint32();

    else if ( v.is("track") )
        thdx.tracking = v.get_uint8() + 1;

    else if ( v.is("ip") )
        thdx.ip_address = sfip_var_from_string(v.get_string(), "event_filter");

    else if ( v.is("count") )
        thdx.count = v.get_int32();

    else if ( v.is("seconds") )
        thdx.seconds = v.get_uint32();

    else if ( v.is("type") )
        thdx.type = v.get_uint8();

    return true;
}

bool EventFilterModule::begin(const char*, int, SnortConfig*)
{
    memset(&thdx, 0, sizeof(thdx));
    thdx.priority = THD_PRIORITY_SUPPRESS;
    thdx.tracking = THD_TRK_NONE;
    return true;
}

bool EventFilterModule::end(const char*, int idx, SnortConfig* sc)
{
    if ( idx && sfthreshold_create(sc, sc->threshold_config, &thdx, get_network_policy()->policy_id) )
    {
        ParseError("bad event_filter configuration [%d]", idx);
        return false;
    }
    return true;
}

//-------------------------------------------------------------------------
// rate_filter module
//-------------------------------------------------------------------------

function<const char*()> get_action_types = []()
{ return PluginManager::get_available_plugins(PT_IPS_ACTION); };

static const Parameter rate_filter_params[] =
{
    { "gid", Parameter::PT_INT, "0:8129", "1",
      "rule generator ID" },

    { "sid", Parameter::PT_INT, "0:max32", "1",
      "rule signature ID" },

    { "track", Parameter::PT_ENUM, "by_src | by_dst | by_rule", "by_src",
      "filter only matching source or destination addresses" },

    { "count", Parameter::PT_INT, "0:max32", "1",
      "number of events in interval before tripping" },

    { "seconds", Parameter::PT_INT, "0:max32", "1",
      "count interval" },

    { "new_action", Parameter::PT_DYNAMIC, (void*)&get_action_types, "alert",
      "take this action on future hits until timeout" },

    { "timeout", Parameter::PT_INT, "0:max32", "1",
      "seconds the new action applies before reverting (0 = never revert)" },

    { "apply_to", Parameter::PT_ADDR_LIST, nullptr, nullptr,
      "restrict filter to these addresses according to track" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define rate_filter_help \
    "configure rate filters (which change rule actions)"

const PegInfo rate_filter_peg_names[] =
{
    { CountType::SUM, "no_memory", "number of times rate filter ran out of memory" },
    { CountType::SUM, "recoveries", "number of tracked addresses dropped to make room for another" },
    { CountType::END, nullptr, nullptr }
};


class RateFilterModule : public Module
{
public:
    RateFilterModule() : Module("rate_filter", rate_filter_help, rate_filter_params, true)
    { thdx.init(); }

    ~RateFilterModule() override;
    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    const PegInfo* get_pegs() const override
    {
        return rate_filter_peg_names;
    }

    PegCount* get_counts() const override
    {
        return reinterpret_cast<PegCount*>(&rate_filter_stats);
    }

    Usage get_usage() const override
    { return INSPECT; }

private:
    tSFRFConfigNode thdx;
};

RateFilterModule::~RateFilterModule()
{
    RateFilter_Cleanup();
    if ( thdx.applyTo )
        sfvar_free(thdx.applyTo);
}

bool RateFilterModule::set(const char*, Value& v, SnortConfig*)
{
    if ( v.is("gid") )
        thdx.gid = v.get_uint32();

    else if ( v.is("sid") )
        thdx.sid = v.get_uint32();

    else if ( v.is("track") )
        thdx.tracking = (SFRF_TRACK)(v.get_uint8() + 1);

    else if ( v.is("count") )
        thdx.count = v.get_uint32();

    else if ( v.is("seconds") )
        thdx.seconds = v.get_uint32();

    else if ( v.is("timeout") )
        thdx.timeout = v.get_uint32();

    else if ( v.is("apply_to") )
        thdx.applyTo = sfip_var_from_string(v.get_string(), "rate_filter");

    else if ( v.is("new_action") )
    {
        thdx.newAction = IpsAction::get_type(v.get_string());

        if ( !IpsAction::is_valid_action(thdx.newAction) )
            ParseError("unknown new_action type rate_filter configuration %s",
                    v.get_string());
    }

    return true;
}

bool RateFilterModule::begin(const char*, int, SnortConfig*)
{
    thdx.init();
    return true;
}

bool RateFilterModule::end(const char*, int idx, SnortConfig* sc)
{
    if ( idx && RateFilter_Create(sc, sc->rate_filter_config,  &thdx) )
        ParseError("bad rate_filter configuration [%d]", idx);

    thdx.applyTo = nullptr;
    return true;
}

//-------------------------------------------------------------------------
// hosts module
//-------------------------------------------------------------------------

static const Parameter service_params[] =
{
    { "name", Parameter::PT_STRING, nullptr, nullptr,
      "service identifier" },

    { "proto", Parameter::PT_ENUM, "tcp | udp", "tcp",
      "IP protocol" },

    { "port", Parameter::PT_PORT, nullptr, nullptr,
      "port number" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter hosts_params[] =
{
    { "ip", Parameter::PT_ADDR, nullptr, "0.0.0.0/32",
      "hosts address / CIDR" },

    { "frag_policy", Parameter::PT_ENUM, IP_POLICIES, nullptr,
      "defragmentation policy" },

    { "tcp_policy", Parameter::PT_ENUM, TCP_POLICIES, nullptr,
      "TCP reassembly policy" },

    { "services", Parameter::PT_LIST, service_params, nullptr,
      "list of service parameters" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define hosts_help \
    "configure hosts"

class HostsModule : public Module
{
public:
    HostsModule() : Module("hosts", hosts_help, hosts_params, true)
    { }

    ~HostsModule() override
    { assert(!host); }

    bool set(const char*, Value&, SnortConfig*) override;
    bool begin(const char*, int, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

    const PegInfo* get_pegs() const override
    { return HostAttributesManager::get_pegs(); }

    PegCount* get_counts() const override
    { return HostAttributesManager::get_peg_counts(); }

    Usage get_usage() const override
    { return GLOBAL; }

private:
    HostServiceDescriptor service;
    HostAttributesEntry host = nullptr;
};

bool HostsModule::set(const char*, Value& v, SnortConfig* sc)
{
    if ( host and v.is("ip") )
    {
        SfIp addr;
        v.get_addr(addr);
        host->set_ip_addr(addr);
    }

    else if ( host and v.is("frag_policy") )
        host->set_frag_policy(v.get_uint8() + 1);

    else if ( host and v.is("tcp_policy") )
        host->set_stream_policy(v.get_uint8());

    else if ( v.is("name") )
        service.snort_protocol_id = sc->proto_ref->add(v.get_string());

    else if ( v.is("proto") )
        service.ipproto = sc->proto_ref->add(v.get_string());

    else if ( v.is("port") )
        service.port = v.get_uint16();

    return true;
}

bool HostsModule::begin(const char* fqn, int idx, SnortConfig*)
{
    if ( idx && !strcmp(fqn, "hosts.services") )
        service.reset();
    else if ( idx && !strcmp(fqn, "hosts") )
        host.reset(new HostAttributesDescriptor);

    return true;
}

bool HostsModule::end(const char* fqn, int idx, SnortConfig* sc)
{
    if ( idx && !strcmp(fqn, "hosts.services") )
    {
        bool updated = false;
        host->update_service(service.port, service.ipproto, service.snort_protocol_id, updated);
        service.reset();
    }
    else if ( idx && !strcmp(fqn, "hosts") )
    {
        if ( !HostAttributesManager::add_host(host, sc) )
            host.reset();
        host = nullptr;
    }

    return true;
}

//-------------------------------------------------------------------------
// File policy module
//-------------------------------------------------------------------------

static const Parameter file_when_params[] =
{
    // FIXIT-M when.policy_id should be an arbitrary string auto converted
    // into index for binder matching and lookups
    { "file_type_id", Parameter::PT_INT, "0:max32", "0",
      "unique ID for file type in file magic rule" },

    { "sha256", Parameter::PT_STRING, nullptr, nullptr,
      "SHA 256" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter file_use_params[] =
{
    { "verdict", Parameter::PT_ENUM, "unknown | log | stop | block | reset ", "unknown",
      "what to do with matching traffic" },

    { "enable_file_type", Parameter::PT_BOOL, nullptr, "false",
      "true/false -> enable/disable file type identification" },

    { "enable_file_signature", Parameter::PT_BOOL, nullptr, "false",
      "true/false -> enable/disable file signature" },

    { "enable_file_capture", Parameter::PT_BOOL, nullptr, "false",
      "true/false -> enable/disable file capture" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter file_policy_rule_params[] =
{
    { "when", Parameter::PT_TABLE, file_when_params, nullptr,
      "match criteria" },

    { "use", Parameter::PT_TABLE, file_use_params, nullptr,
      "target configuration" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

static const Parameter file_policy_params[] =
{
    { "enable_type", Parameter::PT_BOOL, nullptr, "true",
      "enable type ID" },

    { "enable_signature", Parameter::PT_BOOL, nullptr, "false",
      "enable signature calculation" },

    { "enable_capture", Parameter::PT_BOOL, nullptr, "false",
      "enable file capture" },

    { "verdict_delay", Parameter::PT_INT, "0:max53", "0",
      "number of queries to return final verdict" },

    { "rules", Parameter::PT_LIST, file_policy_rule_params, nullptr,
      "list of file rules" },

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};


#define file_policy_help "configure file policy"

class FilePolicyModule : public Module
{
public:
    FilePolicyModule() : Module("file_policy", file_policy_help, file_policy_params)
    { }
    bool begin(const char*, int, SnortConfig*) override;
    bool set(const char*, Value&, SnortConfig*) override;
    bool end(const char*, int, SnortConfig*) override;

private:
    FileRule file_rule;
};

bool FilePolicyModule::begin(const char* fqn, int idx, SnortConfig*)
{
    if (idx && !strcmp(fqn, "file_policy.rules"))
        file_rule.clear();
    return true;
}

bool FilePolicyModule::set(const char* fqn, Value& v, SnortConfig*)
{
    FilePolicy* fp = get_network_policy()->get_file_policy();
    if ( v.is("file_type_id") )
        file_rule.when.type_id = v.get_uint32();

    else if ( v.is("sha256") )
    {
        const size_t sha256_hex_len = 2 * SHA256_HASH_SIZE;
        const std::string sha = v.get_string();

        if ( sha.size() != sha256_hex_len or
            sha.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos )
        {
            ParseError("%s - sha256 must be %zu hexadecimal digits", fqn, sha256_hex_len);
            return false;
        }

        file_rule.when.sha256 = sha;
    }

    else if ( v.is("verdict") )
        file_rule.use.verdict = (FileVerdict)v.get_uint8();

    else if ( v.is("enable_file_type") )
        file_rule.use.type_enabled = v.get_bool();

    else if ( v.is("enable_file_signature") )
        file_rule.use.signature_enabled = v.get_bool();

    else if ( v.is("enable_file_capture") )
    {
        file_rule.use.capture_enabled = v.get_bool();
        if (file_rule.use.capture_enabled && Snort::is_reloading()
            && !FileService::is_file_capture_enabled())
        {
            ReloadError("Changing %s requires a restart.\n", fqn);
            return false;
        }
    }

    else if ( v.is("enable_type") )
        fp->set_file_type(v.get_bool());

    else if ( v.is("enable_signature") )
        fp->set_file_signature(v.get_bool());

    else if ( v.is("enable_capture") )
    {
        if (v.get_bool() and Snort::is_reloading() and !FileService::is_file_capture_enabled())
        {
            ReloadError("Changing %s requires a restart.\n", fqn);
            return false;
        }
        fp->set_file_capture(v.get_bool());
    }

    else if ( v.is("verdict_delay") )
        fp->set_verdict_delay(v.get_int64());

    return true;
}

bool FilePolicyModule::end(const char* fqn, int idx, SnortConfig*)
{
    if (!idx)
        get_network_policy()->get_file_policy()->load();
    if (idx && !strcmp(fqn, "file_policy.rules"))
        get_network_policy()->add_file_policy_rule(file_rule);

    return true;
}

//-------------------------------------------------------------------------
// module manager stuff - move to framework/module_manager.cc
//-------------------------------------------------------------------------

void add_independent_modules()
{
    // parameters must be settable regardless of sequence
    // since Lua calls this by table hash key traversal
    // (which is effectively random)
    // so module interdependencies must come after this phase
    PluginManager::add_module(new SnortModule);

    // these modules are not policy specific
    PluginManager::add_module(new ClassificationsModule);
    PluginManager::add_module(new CodecModule);
    PluginManager::add_module(new DetectionModule);
    PluginManager::add_module(new MemoryModule);
    PluginManager::add_module(new MPDataBusModule);
    PluginManager::add_module(new PacketTracerModule);
    PluginManager::add_module(new PacketsModule);
    PluginManager::add_module(new ProcessModule);
    PluginManager::add_module(new ProfilerModule);
    PluginManager::add_module(new ReferencesModule);
    PluginManager::add_module(new ReloadSurvivorSubscriptionsModule);
    PluginManager::add_module(new SearchEngineModule);
    PluginManager::add_module(new SFDAQModule);
    PluginManager::add_module(new PayloadInjectorModule);
    PluginManager::add_module(new ActionsModule);

    // these could but probably shouldn't be policy specific
    // or should be broken into policy and non-policy parts
    PluginManager::add_module(new AlertsModule);
    PluginManager::add_module(new EventQueueModule);
    PluginManager::add_module(new OutputModule);

    // these modules could be in traffic policy
    PluginManager::add_module(new ActiveModule);
    PluginManager::add_module(new LatencyModule);
    PluginManager::add_module(new SideChannelModule);
    PluginManager::add_module(new HighAvailabilityModule);

    // these modules should be in ips policy
    PluginManager::add_module(new EventFilterModule);
    PluginManager::add_module(new JSNormModule);
    PluginManager::add_module(new RateFilterModule);
    PluginManager::add_module(new SuppressModule);

    // these are preliminary policies
    PluginManager::add_module(new NetworkModule);
    PluginManager::add_module(new InspectionModule);
    PluginManager::add_module(new IpsModule);
    PluginManager::add_module(new FilePolicyModule);

    // these modules replace config and hosts.xml
    PluginManager::add_module(new AttributeTableModule);
    PluginManager::add_module(new HostsModule);
    PluginManager::add_module(new HostTrackerModule);
    PluginManager::add_module(new HostCacheModule);
}

void add_dependent_modules()
{
    PluginManager::add_module(new TraceModule);
#ifdef CRASH_MITIGATOR
    PluginManager::add_module(new MitigatorModule);
#endif
}

#ifdef UNIT_TEST
#include "catch/snort_catch.h"
#include "log/log_errors.h"

TEST_CASE("IPS action variable placeholder detection", "[IpsModule]")
{
    const bool placeholder = is_action_var_placeholder("ips.variables.actions.$var.react");
    const bool action_var = is_action_var_placeholder("ips.variables.actions.REACT_CUSTOM.react");
    const bool missing_child = is_action_var_placeholder("ips.variables.actions.$var");
    const bool net_var = is_action_var_placeholder("ips.variables.nets.$var.react");

    CHECK(placeholder);
    CHECK(!action_var);
    CHECK(!missing_child);
    CHECK(!net_var);
}

TEST_CASE("IPS action variable page rejects missing action variable name", "[IpsModule]")
{
    reset_parse_errors();

    IpsModule module;
    Value page("../custom_page.html");
    page.set(&action_var_react_params[0]);

    const bool accepted = module.set("ips.variables.actions.page", page, nullptr);
    CHECK(!accepted);
    CHECK(get_parse_errors() == 1);
}

TEST_CASE("IPS action variable end validates react page", "[IpsModule]")
{
    IpsModule module;

    const bool placeholder_accepted = module.end("ips.variables.actions.$var.react", 0, nullptr);
    CHECK(placeholder_accepted);

    reset_parse_errors();

    const bool accepted = module.end("ips.variables.actions.REACT_CUSTOM.react", 0, nullptr);
    CHECK(!accepted);
    CHECK(get_parse_errors() == 1);
}

TEST_CASE("IPS action variable end rejects duplicate action variable", "[IpsModule]")
{
    reset_parse_errors();

    IpsPolicy policy;
    policy.commit_action_variable("REACT_DUPLICATE", "react", nullptr);
    set_ips_policy(&policy);

    IpsModule module;
    Value page("../custom_page.html");
    page.set(&action_var_react_params[0]);

    const bool set_accepted =
        module.set("ips.variables.actions.REACT_DUPLICATE.react.page", page, nullptr);
    CHECK(set_accepted);

    const bool end_accepted = module.end("ips.variables.actions.REACT_DUPLICATE.react", 0, nullptr);
    CHECK(!end_accepted);
    CHECK(get_parse_errors() == 1);

    set_ips_policy(static_cast<IpsPolicy*>(nullptr));
}

TEST_CASE("file policy rule rejects malformed sha256", "[FilePolicyModule]")
{
    NetworkPolicy network_policy;
    set_network_policy(&network_policy);

    FilePolicyModule module;

    const char* const digests[] =
    {
        "",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg"
    };

    for ( const char* digest : digests )
    {
        reset_parse_errors();

        Value sha(digest);
        sha.set(&file_when_params[1]);

        const bool accepted = module.set("file_policy.rules.when.sha256", sha, nullptr);
        CHECK(!accepted);
        CHECK(get_parse_errors() == 1);
    }

    set_network_policy(static_cast<NetworkPolicy*>(nullptr));
}

TEST_CASE("file policy rule accepts a 64 digit sha256 in any case", "[FilePolicyModule]")
{
    NetworkPolicy network_policy;
    set_network_policy(&network_policy);

    FilePolicyModule module;

    const char* const digests[] =
    {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789ABCDEF"
    };

    for ( const char* digest : digests )
    {
        reset_parse_errors();

        Value sha(digest);
        sha.set(&file_when_params[1]);

        const bool accepted = module.set("file_policy.rules.when.sha256", sha, nullptr);
        CHECK(accepted);
        CHECK(get_parse_errors() == 0);
    }

    set_network_policy(static_cast<NetworkPolicy*>(nullptr));
}
#endif
