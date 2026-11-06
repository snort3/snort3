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

// http_module_test.cc author Tom Peters <thopeter@cisco.com>
// unit test main

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "helpers/literal_search.h"
#include "log/messages.h"

#include "main/thread_config.h"
#include "service_inspectors/http_inspect/http_js_norm.h"
#include "service_inspectors/http_inspect/http_module.h"
#include "service_inspectors/http_inspect/http_str_to_code.h"
#include "service_inspectors/http_inspect/http_test_manager.h"

#include <memory>

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>
#include <CppUTestExt/MockSupport.h>

using namespace snort;
using namespace HttpEnums;

namespace snort
{
// Stubs whose sole purpose is to make the test code link
void ParseWarning(WarningGroup, const char*, ...) {}
void ParseError(const char*, ...) {}

static ByteBitSet configured_bits;

void Value::get_bits(ByteBitSet& bits) const
{ bits = configured_bits; }
void Value::set_first_token() {}
bool Value::get_next_csv_token(std::string&) { return false; }
bool Value::get_next_token(std::string& ) { return false; }

int DetectionEngine::queue_event(unsigned int, unsigned int) { return 0; }
LiteralSearch::Handle* LiteralSearch::setup() { return nullptr; }
void LiteralSearch::cleanup(LiteralSearch::Handle*) {}
LiteralSearch* LiteralSearch::instantiate(LiteralSearch::Handle*, const uint8_t*, unsigned, bool,
    bool) { return nullptr; }
void DecodeConfig::set_decompress_pdf(bool) {}
void DecodeConfig::set_decompress_swf(bool) {}
void DecodeConfig::set_decompress_zip(bool) {}
void DecodeConfig::set_decompress_vba(bool) {}

SearchTool::~SearchTool() {}
unsigned get_instance_id()
{ return 0; }
unsigned ThreadConfig::get_instance_max() { return 1; }
}

void show_stats(const PegCount*, const PegInfo*, unsigned, const char*) { }
void show_stats(const PegCount*, const PegInfo*, const std::vector<unsigned>&, const char*, FILE*) { }

int32_t str_to_code(const char*, const StrCode []) { return 0; }
int32_t str_to_code(const uint8_t*, const int32_t, const StrCode []) { return 0; }
int32_t substr_to_code(const uint8_t*, const int32_t, const StrCode []) { return 0; }
long HttpTestManager::print_amount {};
bool HttpTestManager::print_hex {};

snort::SearchTool* js_create_mpse_open_tag() { return nullptr; }
snort::SearchTool* js_create_mpse_tag_type() { return nullptr; }
snort::SearchTool* js_create_mpse_tag_attr() { return nullptr; }

int64_t Parameter::get_int(char const*) { return 0; }

static bool set_denied_metacharacters(HttpModule& mod)
{
    const Parameter param = { "denied_metacharacters", Parameter::PT_BIT_LIST, "255", nullptr,
        "test parameter" };
    Value value("");
    value.set(&param);
    return mod.set("http_inspect.denied_metacharacters", value, nullptr);
}

TEST_GROUP(http_peg_count_test)
{
    HttpModule mod;

    void setup() override
    {
        const PegCount* counts = mod.get_counts();
        for (unsigned k=0; k < PEG_COUNT_MAX; k++)
        {
            CHECK(counts[k] == 0);
        }
    }

    void teardown() override
    {
        PegCount* counts = mod.get_counts();
        for (unsigned k=0; k < PEG_COUNT_MAX; k++)
        {
            counts[k] = 0;
        }
    }
};

TEST(http_peg_count_test, increment)
{
    for (unsigned k=0; k < 13; k++)
    {
        HttpModule::increment_peg_counts(PEG_SCAN);
    }
    for (unsigned k=0; k < 27816; k++)
    {
       HttpModule::increment_peg_counts(PEG_INSPECT);
    }
    const PegCount* counts = mod.get_counts();
    CHECK(counts[PEG_SCAN] == 13);
    CHECK(counts[PEG_INSPECT] == 27816);
}

TEST(http_peg_count_test, zero_out)
{
    for (unsigned k=0; k < 12; k++)
    {
        HttpModule::increment_peg_counts(PEG_INSPECT);
    }
    PegCount* counts = mod.get_counts();
    CHECK(counts[PEG_INSPECT] == 12);
    counts[PEG_INSPECT] = 0;
    HttpModule::increment_peg_counts(PEG_INSPECT);
    counts = mod.get_counts();
    CHECK(counts[PEG_INSPECT] == 1);
}

TEST_GROUP(http_config_test)
{
    HttpModule mod;

    void setup() override
    {
        configured_bits.reset();
        CHECK(mod.begin("http_inspect", 0, nullptr));
    }
};

TEST(http_config_test, denied_metacharacters_default_empty)
{
    std::unique_ptr<const HttpParaList> params(mod.get_once_params());
    CHECK(params->denied_metacharacters.none());
    CHECK_FALSE(params->denied_metacharacters_enabled);
}

TEST(http_config_test, denied_metacharacters_loads_byte_endpoints)
{
    configured_bits.set(0);
    configured_bits.set(255);

    CHECK(set_denied_metacharacters(mod));

    std::unique_ptr<const HttpParaList> params(mod.get_once_params());
    CHECK(params->denied_metacharacters[0]);
    CHECK(params->denied_metacharacters[255]);
    CHECK(params->denied_metacharacters_enabled);
    LONGS_EQUAL(2, params->denied_metacharacters.count());
}

TEST(http_config_test, denied_metacharacters_do_not_carry_across_configuration)
{
    configured_bits.set(92);

    CHECK(set_denied_metacharacters(mod));

    delete mod.get_once_params();
    CHECK(mod.begin("http_inspect", 0, nullptr));

    std::unique_ptr<const HttpParaList> params(mod.get_once_params());
    CHECK(params->denied_metacharacters.none());
    CHECK_FALSE(params->denied_metacharacters_enabled);
}

TEST(http_config_test, denied_metacharacters_are_isolated_per_module)
{
    HttpModule other_mod;
    CHECK(other_mod.begin("http_inspect", 0, nullptr));

    configured_bits.set(1);
    CHECK(set_denied_metacharacters(mod));

    configured_bits.reset();
    configured_bits.set(127);
    CHECK(set_denied_metacharacters(other_mod));

    std::unique_ptr<const HttpParaList> params(mod.get_once_params());
    std::unique_ptr<const HttpParaList> other_params(other_mod.get_once_params());
    CHECK(params->denied_metacharacters[1]);
    CHECK_FALSE(params->denied_metacharacters[127]);
    CHECK(params->denied_metacharacters_enabled);
    CHECK_FALSE(other_params->denied_metacharacters[1]);
    CHECK(other_params->denied_metacharacters[127]);
    CHECK(other_params->denied_metacharacters_enabled);
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
