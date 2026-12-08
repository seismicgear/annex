cmake_minimum_required(VERSION 3.22)
project(KIRtcNativeDtls LANGUAGES C CXX)

set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(FIPS OFF CACHE BOOL "" FORCE)
set(FIPS_SHARED OFF CACHE BOOL "" FORCE)
set(BORINGSSL_PREFIX ki_rtc_bssl_9c0e2c3d CACHE STRING "" FORCE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT IS_ABSOLUTE "${KI_RTC_BORINGSSL_SOURCE}" OR
   NOT EXISTS "${KI_RTC_BORINGSSL_SOURCE}/include/openssl/prefix_symbols.h")
    message(FATAL_ERROR "The admitted repository-owned BoringSSL source is required")
endif()
add_subdirectory("${KI_RTC_BORINGSSL_SOURCE}" boringssl EXCLUDE_FROM_ALL)
set_target_properties(ssl PROPERTIES OUTPUT_NAME ki_rtc_bssl_ssl_9c0e2c3d)
set_target_properties(crypto PROPERTIES OUTPUT_NAME ki_rtc_bssl_crypto_9c0e2c3d)

add_library(ki_rtc_dtls_native STATIC dtls_adapter.cc)
target_compile_definitions(ki_rtc_dtls_native PRIVATE BORINGSSL_PREFIX=ki_rtc_bssl_9c0e2c3d)
target_include_directories(ki_rtc_dtls_native BEFORE PRIVATE
    "${KI_RTC_BORINGSSL_SOURCE}/include")
target_link_libraries(ki_rtc_dtls_native PRIVATE ssl crypto)
if(MSVC)
    target_compile_options(ki_rtc_dtls_native PRIVATE /EHsc /W4)
else()
    target_compile_options(ki_rtc_dtls_native PRIVATE -fexceptions -fvisibility=hidden -Wall -Wextra)
endif()

foreach(native_target ssl crypto ki_rtc_dtls_native)
    set_target_properties(${native_target} PROPERTIES
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/ki-lib"
        ARCHIVE_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/ki-lib"
        ARCHIVE_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/ki-lib"
        ARCHIVE_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}/ki-lib"
        ARCHIVE_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}/ki-lib")
endforeach()
