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

// pub_sub_dns_events_test.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "pub_sub/dns_events.h"
#include "service_inspectors/dns/dns.h"

#include <CppUTest/CommandLineTestRunner.h>
#include <CppUTest/TestHarness.h>

using namespace snort;

// dns.cc stubs
// cppcheck-suppress functionStatic ; stub must match the real member declaration
SfIp DnsResponseIp::get_ip() { return SfIp(); }
// cppcheck-suppress functionStatic ; stub must match the real member declaration
FqdnTtl DnsResponseFqdn::get_fqdn() { return FqdnTtl("", 0); }
// cppcheck-suppress functionStatic ; stub must match the real member declaration
void DnsResponseFqdn::update_ttl(uint32_t) { }
const std::string& DNSData::qtype_name(uint16_t, bool*)
{ static const std::string s; return s; }
void DNSData::get_rr_data(const Packet*, const std::vector<uint16_t>&, std::string&, std::string*)
{ }

TEST_GROUP(pub_sub_dns_events_test) { };

TEST(pub_sub_dns_events_test, empty_events_use_no_memory)
{
    DnsResponseDataEvents events;
    CHECK_EQUAL(0, events.container_mem_usage());
}

TEST(pub_sub_dns_events_test, estimate_uses_capacity_and_survives_clear)
{
    DnsResponseDataEvents events;
    DnsResponseIp ip;
    DnsResponseFqdn fqdn;

    for (int i = 0; i < 3; i++)
        events.add_ip(ip);
    for (int i = 0; i < 2; i++)
        events.add_fqdn(fqdn, 0);

    const size_t usage = events.container_mem_usage();
    const size_t fqdn_part = events.get_fqdns().capacity() * sizeof(DnsResponseFqdn);
    CHECK(fqdn_part >= 2 * sizeof(DnsResponseFqdn));
    CHECK(usage >= fqdn_part + 3 * sizeof(DnsResponseIp));
    CHECK_EQUAL(0, (usage - fqdn_part) % sizeof(DnsResponseIp));

    // clear_data() empties the vectors but keeps their storage
    events.clear_data();
    CHECK(events.get_fqdns().empty());
    CHECK_EQUAL(usage, events.container_mem_usage());
}

int main(int argc, char** argv)
{
    return CommandLineTestRunner::RunAllTests(argc, argv);
}
