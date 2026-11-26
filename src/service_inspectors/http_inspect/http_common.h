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
// http_common.h author Tom Peters <thopeter@cisco.com>

#ifndef HTTP_COMMON_H
#define HTTP_COMMON_H

#include <cstdint>

#define HTTP_CLASSIC_BUFFER_NAMES \
    "file_data",                  \
    "http_client_body",           \
    "http_cookie",                \
    "http_header",                \
    "http_method",                \
    "http_param",                 \
    "http_raw_body",              \
    "http_raw_cookie",            \
    "http_raw_header",            \
    "http_raw_request",           \
    "http_raw_status",            \
    "http_raw_trailer",           \
    "http_raw_uri",               \
    "http_stat_code",             \
    "http_stat_msg",              \
    "http_trailer",               \
    "http_true_ip",               \
    "http_uri",                   \
    "http_version",               \
    "js_data",                    \
    "vba_data",                   \
    "http_decoded_uri",           \
    "http_method_str",            \
    "http_request_size",          \
    "http_request_line_length",   \
    "http_response_size",         \
    "http_version_str",           \
    "http_user_agent_str",        \
    "http_referer_str",           \
    "detail_119_20",              \
    "detail_119_287",             \
    "detail_119_298",             \
    "detail_119_299",             \
    "detail_119_300",             \
    "detail_119_301",             \
    "detail_119_302",             \
    "detail_119_303",             \
    "detail_119_304",             \
    "detail_119_305",             \
    "detail_119_306",             \
    "detail_119_307",             \
    "detail_119_308"

namespace HttpCommon
{
// Field status codes for when no valid value is present in length or integer value. Positive
// values are actual length or field value.
enum StatusCode { STAT_NO_SOURCE=-16, STAT_NOT_CONFIGURED=-15, STAT_NOT_COMPUTE=-14,
    STAT_PROBLEMATIC=-12, STAT_NOT_PRESENT=-11, STAT_EMPTY_STRING=0, STAT_OTHER=1 };

// Message originator--client or server
enum SourceId { SRC__NOT_COMPUTE=-14, SRC_CLIENT=0, SRC_SERVER=1 };

// Type of message section
enum SectionType { SEC_DISCARD = -19, SEC_ABORT = -18, SEC__NOT_COMPUTE=-14, SEC__NOT_PRESENT=-11,
    SEC_REQUEST = 2, SEC_STATUS, SEC_HEADER, SEC_BODY_CL, SEC_BODY_CHUNK, SEC_TRAILER,
    SEC_BODY_OLD, SEC_BODY_HX };

inline bool is_body(SectionType st)
{
    return (st == SEC_BODY_CL || st == SEC_BODY_CHUNK || st == SEC_BODY_OLD || st == SEC_BODY_HX);
}

// Caters to all extended versions of HTTP, i.e. HTTP/2, HTTP/3
enum HXBodyState { HX_BODY_NOT_COMPLETE, HX_BODY_LAST_SEG, HX_BODY_COMPLETE,
    HX_BODY_COMPLETE_EXPECT_TRAILERS, HX_BODY_NO_BODY };

// Facts lost when HTTP/X header fields are translated to HTTP/1 form.
struct HXHeaderInfo
{
    bool cookie_fields_merged = false;
};

enum
{
    TRACE_COMPRESS,
};

} // end namespace HttpCommon

#endif

