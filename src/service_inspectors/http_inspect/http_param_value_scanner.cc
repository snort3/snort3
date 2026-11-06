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
// http_param_value_scanner.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "http_param_value_scanner.h"

#include <algorithm>
#include <cstring>

const Field& HttpParamValueScanner::normalize(const Field& raw, Field& normalized,
    const HttpParaList::UriParam& uri_param)
{
    if (!UriNormalizer::classic_need_norm(raw, false, uri_param))
        return raw;

    UriNormalizer::classic_normalize(raw, normalized, false, uri_param);
    return normalized;
}

std::unique_ptr<HttpParamValueMatch> HttpParamValueScanner::check_field(const uint8_t* data,
    uint32_t length, const ByteBitSet& denied, const HttpParaList::UriParam& uri_param,
    bool name_known)
{
    const uint8_t* const equal = static_cast<const uint8_t*>(memchr(data, '=', length));
    if (!equal)
        return nullptr;

    const uint32_t name_length = equal - data;
    const Field raw_value(length - name_length - 1, equal + 1);
    Field normalized_value;
    const Field& value = normalize(raw_value, normalized_value, uri_param);

    for (int32_t i = 0; i < value.length(); ++i)
    {
        if (!denied[value.start()[i]])
            continue;

        std::unique_ptr<HttpParamValueMatch> match(new HttpParamValueMatch);
        match->value = value.start()[i];
        if (name_known)
        {
            const Field raw_name(name_length, data);
            Field normalized_name;
            const Field& name = normalize(raw_name, normalized_name, uri_param);
            match->name_length = static_cast<int16_t>(
                std::min<int32_t>(name.length(), HttpEnums::MAX_FIELD_NAME_LENGTH));
            if (match->name_length > 0)
                std::copy_n(name.start(), match->name_length, match->name.begin());
        }
        return match;
    }

    return nullptr;
}

std::unique_ptr<HttpParamValueMatch> HttpParamValueScanner::scan(const uint8_t* data,
    uint32_t length, const ByteBitSet& denied, const HttpParaList::UriParam& uri_param,
    bool leading_name_unknown)
{
    if (length == 0)
        return nullptr;

    const uint8_t* current = data;
    const uint8_t* const end = data + length;
    bool name_known = !leading_name_unknown;

    while (current < end)
    {
        const uint8_t* next = static_cast<const uint8_t*>(memchr(current, '&', end - current));
        if (!next)
            next = end;

        std::unique_ptr<HttpParamValueMatch> match =
            check_field(current, next - current, denied, uri_param, name_known);
        if (match)
            return match;

        if (next == end)
            break;

        current = next + 1;
        name_known = true;
    }

    return nullptr;
}
