if ( ENABLE_UNIT_TESTS )
    add_library(extr_cpputest_deps OBJECT EXCLUDE_FROM_ALL
        ../../sfip/sf_ip.cc
    )
endif ( ENABLE_UNIT_TESTS )

set(HTTP_COMPRESSION_LIBS ${ZLIB_LIBRARIES})

if ( HAVE_BROTLI )
    list(APPEND HTTP_COMPRESSION_LIBS ${BROTLI_LIBRARIES})
endif()

add_cpputest( pub_sub_http_event_test
    SOURCES
        ../http_events.cc
)
add_cpputest( pub_sub_http_request_body_event_test
    SOURCES
        ../http_request_body_event.cc
        ../../service_inspectors/http_inspect/http_msg_body_cl.cc
)
add_cpputest( pub_sub_http_body_event_test
    SOURCES
        ../http_body_event.cc
)
add_cpputest( pub_sub_http_form_data_event_test
    SOURCES
        ../http_form_data_event.cc
)
add_cpputest( pub_sub_eve_process_event_test
    SOURCES
        ../eve_process_event.h
)
add_cpputest( pub_sub_ssh_events_test
    SOURCES
        ../ssh_events.cc
)
add_cpputest( pub_sub_dns_events_test
    SOURCES
        ../dns_events.cc
)

add_cpputest( pub_sub_http_transaction_end_event_test
    SOURCES
        ../http_transaction_end_event.cc
        ../../service_inspectors/http_inspect/http_context_data.cc
        ../../service_inspectors/http_inspect/http_transaction.cc
        ../../service_inspectors/http_inspect/http_flow_data.cc
        ../../service_inspectors/http_inspect/http_test_manager.cc
        ../../service_inspectors/http_inspect/http_test_input.cc
        ../../service_inspectors/http_inspect/http_field.cc
        ../../service_inspectors/http_inspect/http_compress_stream.cc
    LIBS ${HTTP_COMPRESSION_LIBS}
)
add_cpputest( pub_sub_ftp_events_test
    SOURCES
        ../ftp_events.h
        $<TARGET_OBJECTS:extr_cpputest_deps>
)
add_cpputest( pub_sub_detection_events_test
    SOURCES
        ../detection_events.cc
)
add_cpputest( pub_sub_file_events_test
    SOURCES
        ../file_events.cc
)
