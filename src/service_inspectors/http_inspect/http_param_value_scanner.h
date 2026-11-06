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
// http_param_value_scanner.h author Cisco

#ifndef HTTP_PARAM_VALUE_SCANNER_H
#define HTTP_PARAM_VALUE_SCANNER_H

#include <array>
#include <cstdint>
#include <memory>

#include "http_enum.h"
#include "http_uri_norm.h"
#include "utils/bits.h"

struct HttpParamValueMatch
{
    static constexpr int16_t NAME_NOT_AVAILABLE = -1;

    uint8_t value = 0;
    std::array<uint8_t, HttpEnums::MAX_FIELD_NAME_LENGTH> name = {};
    int16_t name_length = NAME_NOT_AVAILABLE;
};

class HttpParamValueScanner
{
public:
    static std::unique_ptr<HttpParamValueMatch> scan(const uint8_t*, uint32_t,
        const ByteBitSet&, const HttpParaList::UriParam&, bool leading_name_unknown);

private:
    static std::unique_ptr<HttpParamValueMatch> check_field(const uint8_t*, uint32_t,
        const ByteBitSet&, const HttpParaList::UriParam&, bool name_known);
    static const Field& normalize(const Field&, Field&, const HttpParaList::UriParam&);
};

#endif
