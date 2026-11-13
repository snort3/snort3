add_cpputest( obfuscator_test
    SOURCES ../obfuscator.cc
)

add_cpputest( batched_logger_test
    SOURCES
        ../batched_logger.cc
        batched_logger_test_stubs.cc
    LIBS
        Threads::Threads
)
