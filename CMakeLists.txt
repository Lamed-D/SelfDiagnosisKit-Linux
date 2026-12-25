cmake_minimum_required(VERSION 3.16)
project(SelfDiagnosisKitLinux VERSION 0.1.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SDK_STATIC_BUILD "Build fully static Linux ELF binary (recommended on Alpine/musl)" OFF)
option(SDK_BUILD_TESTS "Enable CTest target using --selftest" ON)

if(SDK_STATIC_BUILD)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(YARA REQUIRED IMPORTED_TARGET yara)

set(SDK_SOURCES
    src/main.cpp
    src/Core/Types.cpp
    src/Core/CryptoUtil.cpp
    src/Core/ArchiveUtil.cpp
    src/Core/OsDetect.cpp
    src/Collector/ConfigParser.cpp
    src/Collector/LinuxCollector.cpp
    src/Engine/RuleCodec.cpp
    src/Engine/LineParseModule.cpp
    src/Engine/UtmpModule.cpp
    src/Engine/YaraScanner.cpp
    src/Report/ReportGenerator.cpp
    src/UI/TuiManager.cpp
    src/SelfTest/SelfTest.cpp
)

add_executable(selfdiag ${SDK_SOURCES})

target_include_directories(selfdiag PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${YARA_INCLUDE_DIRS}
)

target_compile_definitions(selfdiag PRIVATE
    SDK_VERSION="${PROJECT_VERSION}"
)

target_compile_options(selfdiag PRIVATE
    -Wall -Wextra -Wno-unused-parameter
    $<$<CONFIG:Release>:-O2>
)

if(SDK_STATIC_BUILD)
    target_link_options(selfdiag PRIVATE -static)
    target_link_libraries(selfdiag PRIVATE
        ${YARA_STATIC_LDFLAGS}
        OpenSSL::Crypto
        ZLIB::ZLIB
        Threads::Threads
        m
    )
else()
    target_link_libraries(selfdiag PRIVATE
        PkgConfig::YARA
        OpenSSL::Crypto
        ZLIB::ZLIB
        Threads::Threads
    )
endif()

if(SDK_BUILD_TESTS)
    enable_testing()
    add_test(NAME selfdiag_selftest COMMAND selfdiag --selftest ${CMAKE_BINARY_DIR}/selftest.log)
endif()

install(TARGETS selfdiag RUNTIME DESTINATION bin)
