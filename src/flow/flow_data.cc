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
// flow_data.cc author Russ Combs <rucombs@cisco.com>

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "flow_data.h"

#include <algorithm>
#include <cassert>

#include "flow.h"
#include "managers/plugin_manager.h"

using namespace snort;

unsigned FlowData::flow_data_id = 0;

FlowDataStore::~FlowDataStore()
{ clear(); }

// The pointer array is charged while the store holds flow data. clear() keeps
// it for flow reuse, so an empty retained array is not counted.
static size_t array_mem(const std::vector<FlowData*>& v)
{ return v.capacity() * sizeof(FlowData*); }

void FlowDataStore::set(FlowData* fd)
{
    assert(fd);
    unsigned id = fd->get_id();
    const size_t charged = flow_data.empty() ? 0 : array_mem(flow_data);
    if (flow_data.size() == flow_data.capacity())
        flow_data.reserve(flow_data.size() + FLOW_DATA_INCREMENTS);
    const auto lower = std::lower_bound(flow_data.begin(), flow_data.end(), id,
        [](const FlowData* the_fd, unsigned id)
        { return the_fd->get_id() < id; });
    if (lower == flow_data.end())
        flow_data.emplace_back(fd);
    else
    {
        FlowData* lower_fd = *lower;
        if (lower_fd->get_id() == id)
        {
            // Replacing an existing entry: drop the old object's fixed
            // footprint before it is deleted.
            owner_flow->sub_mem(lower_fd->size_of());
            delete lower_fd;
            *lower = fd;
        }
        else
            flow_data.emplace(lower, fd);
    }
    // Stamp the owning flow on the attached object so it can push its own
    // dynamic allocations, and account its fixed footprint here so the
    // contribution is symmetric with the sub_mem in erase()/clear().
    fd->set_flow(owner_flow);
    owner_flow->add_mem(fd->size_of() + array_mem(flow_data) - charged);
}

void FlowDataStore::erase(unsigned id)
{
    const auto lower = std::lower_bound(flow_data.begin(), flow_data.end(), id,
        [](const FlowData* the_fd, unsigned id)
        { return the_fd->get_id() < id; });
    if (lower != flow_data.end() && (*lower)->get_id() == id)
    {
        FlowData* lower_fd = *lower;
        owner_flow->sub_mem(lower_fd->size_of());
        flow_data.erase(lower);
        if (flow_data.empty())
            owner_flow->sub_mem(array_mem(flow_data));
        delete lower_fd;
    }
}

void FlowDataStore::clear()
{
    // Cannot use unique_ptr because resize and pop_back leave the flow_data element in
    // the vector. This can lead to crashes if the vector is used during the flow data destruction.
    while (!flow_data.empty())
    {
        FlowData* fd = flow_data.back();
        flow_data.pop_back();
        owner_flow->sub_mem(fd->size_of());
        if (flow_data.empty())
            owner_flow->sub_mem(array_mem(flow_data));
        delete fd;
    }
}

FlowData* FlowDataStore::get(unsigned id) const
{
    const auto lower = std::lower_bound(flow_data.begin(), flow_data.end(), id,
        [](const FlowData* the_fd, unsigned id)
        { return the_fd->get_id() < id; });
    if (lower == flow_data.end())
        return nullptr;
    FlowData* lower_fd = *lower;
    return (lower_fd->get_id() == id) ? lower_fd : nullptr;
}

bool FlowDataStore::empty() const
{ return flow_data.empty(); }

void FlowDataStore::call_handlers(Packet* p, FlowDataHandlerType handler_type) const
{
    // handle_eof modifies flow_data, so we must make a temporary vector to be walked
    std::vector<FlowData*> fd_ptrs;
    fd_ptrs.reserve(flow_data.size());
    for (FlowData* fd : flow_data)
    {
        assert(fd);
        fd_ptrs.push_back(fd);
    }

    for (FlowData* fd : fd_ptrs)
    {
        switch (handler_type)
        {
            case HANDLER_RETRANSMIT:
                fd->handle_retransmit(p);
                break;
            case HANDLER_EOF:
                fd->handle_eof(p);
                break;
            default:
                assert(!"Invalid handler type");
        }
    }
}

unsigned FlowData::create_flow_data_id()
{ return ++flow_data_id; }

void FlowData::init(unsigned u)
{
    assert(u > 0);
    id = u;
}

FlowData::FlowData(unsigned u)
{
    init(u);
}

FlowData::FlowData(unsigned u, const char* name)
{
    init(u);
    plugin = PluginManager::get_plugin(name);
}

FlowData::~FlowData()
{ }

