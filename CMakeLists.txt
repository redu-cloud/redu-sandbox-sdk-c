cmake_minimum_required(VERSION 3.16)
project(redu_sandbox_sdk VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(REDU_BUILD_TESTS "Build the tests (they need Node.js 22.6 or later for the fake API)" ON)
option(REDU_BUILD_SHARED "Build a shared library besides the static one" ON)
option(REDU_SANITIZE "Build the tests with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

file(GLOB REDU_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.c)

set(REDU_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter)

add_library(redu_sandbox_static STATIC ${REDU_SOURCES})
set_target_properties(redu_sandbox_static PROPERTIES OUTPUT_NAME redu-sandbox POSITION_INDEPENDENT_CODE ON)
target_include_directories(redu_sandbox_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_compile_definitions(redu_sandbox_static PRIVATE _GNU_SOURCE)
target_compile_options(redu_sandbox_static PRIVATE ${REDU_WARNINGS})
target_link_libraries(redu_sandbox_static PUBLIC CURL::libcurl Threads::Threads m)
add_library(redu::sandbox ALIAS redu_sandbox_static)

if(REDU_BUILD_SHARED)
    add_library(redu_sandbox_shared SHARED ${REDU_SOURCES})
    set_target_properties(redu_sandbox_shared PROPERTIES OUTPUT_NAME redu-sandbox VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR} C_VISIBILITY_PRESET default)
    target_include_directories(redu_sandbox_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
    target_compile_definitions(redu_sandbox_shared PRIVATE _GNU_SOURCE)
    target_compile_options(redu_sandbox_shared PRIVATE ${REDU_WARNINGS})
    target_link_libraries(redu_sandbox_shared PUBLIC CURL::libcurl Threads::Threads m)
endif()

include(GNUInstallDirs)
install(DIRECTORY include/redu DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS redu_sandbox_static ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(REDU_BUILD_SHARED)
    install(TARGETS redu_sandbox_shared LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/redu-sandbox.pc.in ${CMAKE_CURRENT_BINARY_DIR}/redu-sandbox.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/redu-sandbox.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

if(REDU_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
