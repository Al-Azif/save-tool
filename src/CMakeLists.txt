# Set the minimum version of cmake required
cmake_minimum_required(VERSION 3.10.2)

# Set the project name, version, languages, and description
project(main
    VERSION 0.0.1
    DESCRIPTION "TODO_NAME"
    HOMEPAGE_URL "https://github.com/Al-Azif/TODO_NAME"
    LANGUAGES CXX
)

# configure_file(${CMAKE_SOURCE_DIR}/include/cmake_vars.h.in ${CMAKE_SOURCE_DIR}/include/cmake_vars.h @ONLY)

add_library(SAVE
    ${CMAKE_SOURCE_DIR}/src/common.cc
    ${CMAKE_SOURCE_DIR}/src/crypto.cc
    ${CMAKE_SOURCE_DIR}/src/key_store.cc
    ${CMAKE_SOURCE_DIR}/src/pfs.cc
    ${CMAKE_SOURCE_DIR}/src/save_data_controller.cc
    ${CMAKE_SOURCE_DIR}/src/save_data.cc
    ${CMAKE_SOURCE_DIR}/src/sealed_key.cc
    ${CMAKE_SOURCE_DIR}/src/sfo.cc
)

target_link_libraries(SAVE PRIVATE ZLIB::ZLIB)
target_compile_definitions(SAVE PRIVATE APP_VERSION="${PROJECT_VERSION}")

add_executable(main ${CMAKE_SOURCE_DIR}/src/main.cc)
target_link_libraries(main SAVE)

target_link_libraries(main glog::glog)
target_link_libraries(main gflags)
target_link_libraries(main "-lzip") # TODO: Don't use direct flag
target_link_libraries(main Drogon::Drogon)
if(CMAKE_CRYPTO_LIB STREQUAL "OpenSSL")
    target_link_libraries(main OpenSSL::SSL)
    target_link_libraries(main OpenSSL::Crypto)
endif()
if(CMAKE_CRYPTO_LIB STREQUAL "MbedTLS")
    # TODO:
endif()
if(CMAKE_CRYPTO_LIB STREQUAL "WolfSSL")
    # TODO:
endif()
if(CMAKE_CRYPTO_LIB STREQUAL "LibreSSL")
    # TODO:
endif()
if(CMAKE_CRYPTO_LIB STREQUAL "Botan")
    # TODO:
endif()
if(CMAKE_CRYPTO_LIB STREQUAL "Tink")
    # TODO:
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_link_libraries(main gtest)
    target_link_libraries(main ${CMAKE_THREAD_LIBS_INIT})
endif()
