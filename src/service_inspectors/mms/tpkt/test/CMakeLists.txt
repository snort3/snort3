add_cpputest( osi_pres_decode_test )

add_cpputest( osi_session_decode_test )

add_cpputest( util_tpkt_test )

add_cpputest( mms_splitter_test
    SOURCES
        ../../mms_splitter.cc
        ../../util_tpkt.cc
        ../../../../helpers/ber.cc
)