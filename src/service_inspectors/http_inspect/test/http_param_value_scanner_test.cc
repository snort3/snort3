//--------------------------------------------------------------------------
// Copyright (C) 2026-2026 Cisco and/or its affiliates. All rights reserved.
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
// http_param_value_scanner_test.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <cstdio>
#include <cstring>
#include <string>

#include "detection/detection_engine.h"
#include "log/messages.h"
#include "service_inspectors/http_inspect/http_param_value_scanner.h"
#include "service_inspectors/http_inspect/http_test_manager.h"

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

HttpParaList::UriParam::UriParam() = default;
long HttpTestManager::print_amount = 0;
bool HttpTestManager::print_hex = false;

namespace snort
{
void ParseError(const char*, ...) { }
int DetectionEngine::queue_event(unsigned, unsigned) { return 0; }
}

using MatchPtr = std::unique_ptr<HttpParamValueMatch>;

static MatchPtr scan(const std::string& text, const ByteBitSet& denied,
    const HttpParaList::UriParam& uri_param, bool leading_name_unknown = false)
{
    return HttpParamValueScanner::scan(reinterpret_cast<const uint8_t*>(text.data()), text.length(),
        denied, uri_param, leading_name_unknown);
}

static std::string encoded_name(unsigned length)
{
    std::string name;
    name.reserve(length * 3);
    for (unsigned i = 0; i < length; ++i)
        name.append("%61");
    return name;
}

static void check_match(const MatchPtr& match, uint8_t value, const char* name)
{
    CHECK(match != nullptr);
    CHECK(match->name_length >= 0);
    BYTES_EQUAL(value, match->value);
    const auto name_length = static_cast<size_t>(match->name_length);
    STRNCMP_EQUAL(name, reinterpret_cast<const char*>(match->name.data()), name_length);
    UNSIGNED_LONGS_EQUAL(strlen(name), name_length);
}

static void check_unknown_match(const MatchPtr& match, uint8_t value)
{
    CHECK(match != nullptr);
    BYTES_EQUAL(value, match->value);
    LONGS_EQUAL(HttpParamValueMatch::NAME_NOT_AVAILABLE, match->name_length);
}

TEST_GROUP(http_param_value_scanner_test)
{
    void setup() override
    {
        for (auto& action : uri_param.uri_char)
            action = HttpEnums::CHAR_NORMAL;
        uri_param.uri_char['%'] = HttpEnums::CHAR_PERCENT;
        uri_param.uri_char['+'] = HttpEnums::CHAR_SUBSTIT;
    }

    HttpParaList::UriParam uri_param;
    ByteBitSet denied;
};

TEST(http_param_value_scanner_test, raw_boundaries_precede_component_normalization)
{
    denied.set('&');
    MatchPtr ampersand = scan("flag&a=one%26two&b=safe", denied, uri_param);
    check_match(ampersand, '&', "a");

    denied.reset();
    denied.set('=');
    MatchPtr equals = scan("a=one=two", denied, uri_param);
    check_match(equals, '=', "a");
}

TEST(http_param_value_scanner_test, uses_whole_component_normalization)
{
    denied.set(0x09);
    MatchPtr encoded = scan("item%7Bcode%7D=%09", denied, uri_param);
    check_match(encoded, 0x09, "item{code}");

    MatchPtr malformed = scan("a=%ZZ%09", denied, uri_param);
    check_match(malformed, 0x09, "a");

    MatchPtr literal = scan(std::string("a=one\ttwo", 9), denied, uri_param);
    check_match(literal, 0x09, "a");

    denied.reset();
    denied.set('\\');
    MatchPtr double_decode = scan("a=%255C", denied, uri_param);
    check_match(double_decode, '\\', "a");

    uri_param.iis_double_decode = false;
    CHECK(scan("a=%255C", denied, uri_param) == nullptr);
}

TEST(http_param_value_scanner_test, buffer_end_terminates_last_value)
{
    denied.set(0x09);
    MatchPtr match = scan("foo=abc%09", denied, uri_param);
    check_match(match, 0x09, "foo");
}

TEST(http_param_value_scanner_test, later_section_checks_leading_fragment_value)
{
    denied.set(0x09);
    denied.set(0x0D);

    MatchPtr no_boundary = scan("tail=%09", denied, uri_param, true);
    check_unknown_match(no_boundary, 0x09);

    MatchPtr continuation = scan("9&bar=%09&", denied, uri_param, true);
    check_match(continuation, 0x09, "bar");

    MatchPtr first_hit = scan("Name=%09&b=%0D", denied, uri_param, true);
    check_unknown_match(first_hit, 0x09);

    MatchPtr split_value = scan("text=%09&b=ok", denied, uri_param, true);
    check_unknown_match(split_value, 0x09);

    MatchPtr no_equals = scan("text%09&b=%0D", denied, uri_param, true);
    check_match(no_equals, 0x0D, "b");

    MatchPtr clean_leading_value = scan("tail=ok&b=%09", denied, uri_param, true);
    check_match(clean_leading_value, 0x09, "b");

    CHECK(scan("tail%09", denied, uri_param, true) == nullptr);

    MatchPtr leading_empty = scan("=bad%09&b=ok", denied, uri_param, true);
    check_unknown_match(leading_empty, 0x09);

    MatchPtr delimiter_scope = scan("tail&b=%09", denied, uri_param, true);
    check_match(delimiter_scope, 0x09, "b");
}

TEST(http_param_value_scanner_test, cumulative_initial_view_is_reparsed)
{
    denied.set(0x09);
    CHECK(scan("foo=abc%0", denied, uri_param) == nullptr);
    MatchPtr match = scan("foo=abc%09", denied, uri_param);
    check_match(match, 0x09, "foo");
}

TEST(http_param_value_scanner_test, cumulative_later_view_repeats_synchronization)
{
    denied.set(0x09);
    CHECK(scan("fragment&foo=%0", denied, uri_param, true) == nullptr);
    MatchPtr match = scan("fragment&foo=%09", denied, uri_param, true);
    check_match(match, 0x09, "foo");
}

TEST(http_param_value_scanner_test, cumulative_later_view_rechecks_leading_value)
{
    denied.set(0x09);
    CHECK(scan("tail=%0", denied, uri_param, true) == nullptr);
    MatchPtr match = scan("tail=%09&b=ok", denied, uri_param, true);
    check_unknown_match(match, 0x09);
}

TEST(http_param_value_scanner_test, separate_sections_do_not_reconstruct_escape)
{
    denied.set(0x09);
    CHECK(scan("foo=abc%0", denied, uri_param) == nullptr);
    MatchPtr match = scan("9&bar=%09&", denied, uri_param, true);
    check_match(match, 0x09, "bar");
}

TEST(http_param_value_scanner_test, name_without_value_does_not_match)
{
    denied.set(0x09);
    CHECK(scan("bad%09name&safe=ok", denied, uri_param) == nullptr);
}

TEST(http_param_value_scanner_test, retains_first_byte_and_field_within_one_scan)
{
    denied.set(0x09);
    denied.set(0x0D);
    MatchPtr match = scan("a=%09%0D&b=%0D", denied, uri_param);
    check_match(match, 0x09, "a");
}

TEST(http_param_value_scanner_test, truncates_names_after_normalization)
{
    denied.set(0x09);

    MatchPtr within_limit = scan(encoded_name(40) + "=%09", denied, uri_param);
    check_match(within_limit, 0x09, std::string(40, 'a').c_str());

    MatchPtr over_limit = scan(encoded_name(HttpEnums::MAX_FIELD_NAME_LENGTH + 10) + "=%09",
        denied, uri_param);
    check_match(over_limit, 0x09,
        std::string(HttpEnums::MAX_FIELD_NAME_LENGTH, 'a').c_str());
}

TEST(http_param_value_scanner_test, handles_binary_and_plus_values)
{
    denied.set(0x00);
    MatchPtr nul = scan("a=%00", denied, uri_param);
    check_match(nul, 0x00, "a");

    denied.reset();
    denied.set(0xFF);
    MatchPtr ff = scan("a=%FF", denied, uri_param);
    check_match(ff, 0xFF, "a");

    denied.reset();
    denied.set('+');
    MatchPtr raw_plus = scan("a=+", denied, uri_param);
    check_match(raw_plus, '+', "a");

    MatchPtr encoded_plus = scan("a=%2B", denied, uri_param);
    check_match(encoded_plus, '+', "a");
}

TEST(http_param_value_scanner_test, retains_bounded_match_evidence)
{
    denied.set(0x09);
    const std::string long_name(HttpEnums::MAX_FIELD_NAME_LENGTH + 20, 'a');
    MatchPtr match = scan(long_name + "=%09", denied, uri_param);

    CHECK(match != nullptr);
    UNSIGNED_LONGS_EQUAL(HttpEnums::MAX_FIELD_NAME_LENGTH, match->name_length);
    for (const uint8_t byte : match->name)
        BYTES_EQUAL('a', byte);

    MatchPtr empty_name = scan("=%09", denied, uri_param);
    check_match(empty_name, 0x09, "");
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
