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
// mitigator_api.h author Oleksandr Fatieiev <ofatieie@cisco.com>

#ifndef MITIGATOR_API_H
#define MITIGATOR_API_H

#include <type_traits>
#include <utility>

namespace snort
{

template<typename T>
struct IgnoreValue
{
    T value;
};

template<typename T>
IgnoreValue(T) -> IgnoreValue<T>;

template<typename C>
struct MitigationCleanup
{
    C cleanup;
};

template<typename C>
MitigationCleanup(C) -> MitigationCleanup<C>;

} // namespace snort

#ifdef CRASH_MITIGATOR

#include "mitigator/mitigator.h"

#define SETUP_MITIGATOR(mitigator_name, module_name, ...)                                   \
    static constexpr snort::MitigationPolicy mitigator_name##_policies_[] = __VA_ARGS__;    \
    static constexpr size_t mitigator_name##_num_policies_ =                                \
        sizeof(mitigator_name##_policies_) / sizeof(snort::MitigationPolicy);               \
    static constexpr snort::MitigationConfig mitigator_name##_config_ =                     \
        snort::create_config<mitigator_name##_policies_,                                    \
            mitigator_name##_num_policies_>(module_name);                                   \
    static snort::Mitigator<snort::has_ignore_action<mitigator_name##_policies_,            \
        mitigator_name##_num_policies_>()> mitigator_name { mitigator_name##_config_ }

#define SETUP_PACKET_MITIGATOR(mitigator_name)                                              \
    static snort::PacketMitigator mitigator_name

#else

#define SETUP_MITIGATOR(mitigator_name, ...)                            \
    struct mitigator_name##_type_                                       \
    {                                                                   \
        template<typename F, typename... A>                             \
        decltype(auto) operator()(F&& _f, A&&... _a) const              \
            { return std::forward<F>(_f)(std::forward<A>(_a)...); }     \
                                                                        \
        template<typename T, typename F, typename... A>                 \
        decltype(auto) operator()(snort::IgnoreValue<T>, F&& _f, A&&... _a) const \
            { return std::forward<F>(_f)(std::forward<A>(_a)...); }     \
                                                                        \
        template<typename C, typename F, typename... A>                \
        decltype(auto) operator()(snort::MitigationCleanup<C>, F&& _f, A&&... _a) const \
            { return std::forward<F>(_f)(std::forward<A>(_a)...); }     \
    };                                                                  \
    constexpr mitigator_name##_type_ mitigator_name {}

#define SETUP_PACKET_MITIGATOR(mitigator_name)                          \
    constexpr auto mitigator_name = [](auto*, auto&& _f, auto&&... _args) \
        -> bool {                                                       \
        return std::forward<decltype(_f)>(_f)(                          \
            std::forward<decltype(_args)>(_args)...);                   \
    }

#endif

#endif
