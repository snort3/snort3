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

// flow_stash_test.cc author Shravan Rangaraju <shrarang@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string>

#include "flow/flow.h"
#include "flow/flow_stash.h"
#include "main/snort_config.h"
#include "utils/util.h"

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

using namespace snort;
using namespace std;

static DataHandler* s_handler = nullptr;

void DataBus::subscribe(const PubKey&, unsigned, snort::DataHandler* h)
{ s_handler = h; }

void DataBus::publish(unsigned, unsigned evid, snort::DataEvent& e, snort::Flow* f)
{
    if ( s_handler and evid )
        s_handler->handle(e, f);
}

static SnortConfig snort_conf;

namespace snort
{
SnortConfig::SnortConfig(const char*)
{
    daq_config = nullptr;
    thread_config = nullptr;
}
SnortConfig::~SnortConfig() = default;
const SnortConfig* SnortConfig::get_conf() { return &snort_conf; }

char* snort_strdup(const char* str)
{
    assert(str);
    size_t n = strlen(str) + 1;
    char* p = (char*)snort_alloc(n);
    memcpy(p, str, n);
    return p;
}

// stash takes an owning flow at construction; only the inline add_mem()/
// sub_mem() are exercised, so bare ctor/dtor stubs suffice
Flow::Flow() { }
Flow::~Flow() = default;
FlowDataStore::~FlowDataStore() = default;
// cppcheck-suppress functionStatic ; stub must match the non-static member signature
void FlowDataStore::clear() { }
}

TEST_GROUP(stash_tests)
{
    Flow flow;
};

// Stash tests
TEST(stash_tests, new_int32_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", 10);

    int32_t val;

    CHECK(stash.get("item_1", val));
    CHECK_EQUAL(val, 10);
}

TEST(stash_tests, update_int32_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", 10);
    stash.store("item_1", 20);

    int32_t val;

    CHECK(stash.get("item_1", val));
    CHECK_EQUAL(val, 20);
}

TEST(stash_tests, new_uint32_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", 10u);

    uint32_t val;

    CHECK(stash.get("item_1", val));
    CHECK_EQUAL(val, 10u);
}

TEST(stash_tests, update_uint32_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", 10u);
    stash.store("item_1", 20u);

    uint32_t val;

    CHECK(stash.get("item_1", val));
    CHECK_EQUAL(val, 20u);
}

TEST(stash_tests, new_str_item_ref)
{
    FlowStash stash(&flow);

    stash.store("item_1", "value_1");

    string val;

    CHECK(stash.get("item_1", val));
    STRCMP_EQUAL(val.c_str(), "value_1");
}

TEST(stash_tests, new_str_item_ptr)
{
    FlowStash stash(&flow);

    stash.store("item_1", new string("value_1"));

    string val;

    CHECK(stash.get("item_1", val));
    STRCMP_EQUAL(val.c_str(), "value_1");
}

TEST(stash_tests, update_str_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", "value_1");
    stash.store("item_1", new string("value_2"));

    string val;

    CHECK(stash.get("item_1", val));
    STRCMP_EQUAL(val.c_str(), "value_2");
}

TEST(stash_tests, non_existent_item)
{
    FlowStash stash(&flow);

    stash.store("item_1", 10);

    int32_t val;

    CHECK_FALSE(stash.get("item_2", val));
}

TEST(stash_tests, new_generic_object)
{
    FlowStash stash(&flow);
    StashGenericObject *test_object = new StashGenericObject;

    stash.store("item_1", test_object);

    StashGenericObject *retrieved_object;
    CHECK(stash.get("item_1", retrieved_object));
    POINTERS_EQUAL(test_object, retrieved_object);
}

TEST(stash_tests, update_generic_object)
{
    FlowStash stash(&flow);
    StashGenericObject *test_object = new StashGenericObject;
    stash.store("item_1", test_object);

    StashGenericObject *new_test_object = new StashGenericObject;
    stash.store("item_1", new_test_object);

    StashGenericObject *retrieved_object;
    CHECK(stash.get("item_1", retrieved_object));
    POINTERS_EQUAL(new_test_object, retrieved_object);
}

TEST(stash_tests, non_existent_generic_object)
{
    FlowStash stash(&flow);
    StashGenericObject *retrieved_object;
    CHECK_FALSE(stash.get("item_1", retrieved_object));
}

TEST(stash_tests, mixed_items)
{
    FlowStash stash(&flow);
    StashGenericObject *test_object = new StashGenericObject;

    stash.store("item_1", 10);
    stash.store("item_2", "value_2");
    stash.store("item_3", 30);
    stash.store("item_4", test_object);

    int32_t int32_val;
    string str_val;

    CHECK(stash.get("item_1", int32_val));
    CHECK_EQUAL(int32_val, 10);
    CHECK(stash.get("item_2", str_val));
    STRCMP_EQUAL(str_val.c_str(), "value_2");
    CHECK(stash.get("item_3", int32_val));
    CHECK_EQUAL(int32_val, 30);

    StashGenericObject *retrieved_object;
    CHECK(stash.get("item_4", retrieved_object));
    POINTERS_EQUAL(test_object, retrieved_object);
}

TEST(stash_tests, store_ip)
{
    FlowStash stash(&flow);
    SfIp ip;
    CHECK(ip.set("1.1.1.1") == SFIP_SUCCESS);

    // Disabled
    snort_conf.max_aux_ip = -1;
    CHECK_FALSE(stash.store(ip, nullptr));

    // Enabled without stashing, no duplicate IP checking
    snort_conf.max_aux_ip = 0;
    CHECK_TRUE(stash.store(ip, nullptr));
    CHECK_TRUE(stash.store(ip, nullptr));

    // Enabled with FIFO stashing, duplicate IP checking
    snort_conf.max_aux_ip = 2;
    CHECK_TRUE(stash.store(ip, nullptr));
    CHECK_FALSE(stash.store(ip, nullptr));

    SfIp ip2;
    CHECK(ip2.set("1.1.1.2") == SFIP_SUCCESS);
    CHECK_TRUE(stash.store(ip2, nullptr));
    CHECK_FALSE(stash.store(ip2, nullptr));

    SfIp ip3;
    CHECK(ip3.set("1111::8888") == SFIP_SUCCESS);
    CHECK_TRUE(stash.store(ip3, nullptr));
    CHECK_FALSE(stash.store(ip3, nullptr));
    CHECK_FALSE(stash.store(ip2, nullptr));
    CHECK_TRUE(stash.store(ip, nullptr));
    CHECK_FALSE(stash.store(ip, nullptr));
    CHECK_FALSE(stash.store(ip3, nullptr));
}

TEST(stash_tests, mem_accounting_round_trip)
{
    const size_t baseline = flow.get_mem_usage();

    {
        FlowStash stash(&flow);
        int32_t val = 10;

        stash.store("item_1", val);
        const size_t one_item = flow.get_mem_usage();
        CHECK(one_item > baseline);

        // replacing a key is net zero: the old item is subtracted before the
        // new one is added
        stash.store("item_1", val);
        CHECK_EQUAL(one_item, flow.get_mem_usage());

        // replacing with a shorter string must shrink the total
        stash.store("item_2", "a considerably longer string value");
        const size_t long_str = flow.get_mem_usage();
        stash.store("item_2", "tiny");
        CHECK(flow.get_mem_usage() < long_str);

        // the retained array is charged again when the stash is reused
        stash.reset();
        CHECK_EQUAL(baseline, flow.get_mem_usage());
        stash.store("item_3", val);
        CHECK(flow.get_mem_usage() > baseline);
        stash.reset();
        CHECK_EQUAL(baseline, flow.get_mem_usage());
    }

    // every add_mem() is matched by a sub_mem() once the stash goes away
    CHECK_EQUAL(baseline, flow.get_mem_usage());
    CHECK(flow.get_peak_mem_usage() >= flow.get_mem_usage());
}

int main(int argc, char** argv)
{
    MemoryLeakWarningPlugin::turnOffNewDeleteOverloads();
    return CommandLineTestRunner::RunAllTests(argc, argv);
}

