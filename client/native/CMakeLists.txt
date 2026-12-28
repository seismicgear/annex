cmake_minimum_required(VERSION 3.22)
project(AnnexBrowserDtls LANGUAGES C CXX)
if(NOT EMSCRIPTEN)
    message(FATAL_ERROR "The browser native DTLS target requires the pinned Emscripten toolchain")
endif()
if(NOT IS_ABSOLUTE "${ANNEX_SOURCE_ROOT}" OR
   NOT EXISTS "${ANNEX_SOURCE_ROOT}/third_party/rtc/rtc-dtls/native/dtls_adapter.h")
    message(FATAL_ERROR "The full admitted Annex source is required")
endif()
set(OPENSSL_NO_ASM ON CACHE BOOL "" FORCE)
set(CMAKE_HAVE_LIBC_PTHREAD 1 CACHE INTERNAL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_subdirectory("${ANNEX_SOURCE_ROOT}/third_party/rtc/rtc-dtls/native" native-dtls)
add_executable(annex_browser_dtls dtls_bridge.cc)
target_compile_definitions(annex_browser_dtls PRIVATE BORINGSSL_PREFIX=ki_rtc_bssl_9c0e2c3d)
target_include_directories(annex_browser_dtls BEFORE PRIVATE
    "${ANNEX_SOURCE_ROOT}/third_party/rtc/rtc-dtls/native"
    "${KI_RTC_BORINGSSL_SOURCE}/include")
target_link_libraries(annex_browser_dtls PRIVATE ki_rtc_dtls_native ssl crypto)
target_compile_options(annex_browser_dtls PRIVATE -fexceptions)
target_link_options(annex_browser_dtls PRIVATE
    -fexceptions
    "-sMODULARIZE=1"
    "-sEXPORT_ES6=1"
    "-sEXPORT_NAME=createAnnexDtls"
    "-sENVIRONMENT=web,worker"
    "-sFILESYSTEM=0"
    "-sWASM_BIGINT=1"
    "-sALLOW_MEMORY_GROWTH=1"
    "-sINITIAL_MEMORY=33554432"
    "-sMAXIMUM_MEMORY=268435456"
    "-sSTACK_SIZE=1048576"
    "-sEXPORTED_RUNTIME_METHODS=['HEAPU8']"
    "-sEXPORTED_FUNCTIONS=['_malloc','_free','_annex_browser_identity_new','_annex_browser_identity_free','_annex_browser_certificate','_annex_browser_connect','_ki_rtc_dtls_free','_ki_rtc_dtls_receive','_ki_rtc_dtls_write','_ki_rtc_dtls_pop_datagram','_ki_rtc_dtls_pop_application','_ki_rtc_dtls_timeout','_ki_rtc_dtls_timeout_delay','_ki_rtc_dtls_negotiated','_ki_rtc_dtls_is_closed','_ki_rtc_dtls_export','_ki_rtc_dtls_close']")
set_target_properties(annex_browser_dtls PROPERTIES SUFFIX ".mjs")
