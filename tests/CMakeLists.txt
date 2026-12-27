# CMake rules for the tests directory

# only build tests in Debug mode; the parent CMakeLists guards against other types
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    return()
endif()

# enable CTest infrastructure so add_test() works
enable_testing()

# simple executable to exercise crypto functions and verify known vectors
# additional test sources for the rest of the project
set(TEST_SOURCES
    unit_tests.cc
    crypto_test.cc
    common_test.cc
    key_store_fallback_test.cc
    key_store_test.cc
    mapped_buffer_test.cc
    save_data_controller_test.cc
    sealed_key_test.cc
    pfs_test.cc
    save_data_test.cc
    sfo_test.cc
)
add_executable(unit_tests ${TEST_SOURCES})

# link against core library and dependencies that provide crypto implementation
# (unit_tests is the test executable)
target_link_libraries(unit_tests PRIVATE
    SAVE
    glog::glog
    gflags
    "-lzip" # common.cc uses libzip directly
)
# some SAVE sources (e.g. save_data_controller.cc) depend on drogon and jsoncpp
find_package(Drogon REQUIRED)
find_package(Jsoncpp REQUIRED)
target_link_libraries(unit_tests PRIVATE
    Drogon::Drogon
    Jsoncpp_lib
)

# add GTest linkage for debug builds (and assume available via root CMakeLists)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    find_package(GTest REQUIRED)
    target_link_libraries(unit_tests PRIVATE GTest::GTest GTest::Main GTest::gmock GTest::gmock_main)
    target_link_libraries(unit_tests PRIVATE ${CMAKE_THREAD_LIBS_INIT})
endif()

# ensure include directories are inherited

# crypto linkage conditional on chosen library
if(CMAKE_CRYPTO_LIB STREQUAL "OpenSSL")
    target_link_libraries(unit_tests PRIVATE OpenSSL::Crypto OpenSSL::SSL)
endif()

# register the executable with CTest so the coverage target can run it
add_test(NAME unit_tests COMMAND unit_tests)
# set environment variable for llvm-cov instrumentation; %p expands to PID
set_tests_properties(unit_tests PROPERTIES
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_BINARY_DIR}/coverage-%p.profraw"
)

# include directories from main project are inherited via SAVE library
