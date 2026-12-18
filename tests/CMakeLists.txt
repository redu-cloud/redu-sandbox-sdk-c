# Every tests/test_*.c and tests/test_*.cpp is one test program; each runs its tests against the fake redu API.
add_library(redu_test_support STATIC t.c)
target_link_libraries(redu_test_support PUBLIC redu::sandbox)
target_include_directories(redu_test_support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(redu_test_support PRIVATE REDU_FAKE_SERVE="${CMAKE_CURRENT_SOURCE_DIR}/fake/serve.mjs")

if(REDU_SANITIZE)
    set(REDU_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_compile_options(redu_sandbox_static PRIVATE ${REDU_SAN_FLAGS})
    target_link_options(redu_sandbox_static PUBLIC ${REDU_SAN_FLAGS})
    target_compile_options(redu_test_support PRIVATE ${REDU_SAN_FLAGS})
endif()

file(GLOB REDU_TESTS CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/test_*.c ${CMAKE_CURRENT_SOURCE_DIR}/test_*.cpp)
foreach(src ${REDU_TESTS})
    get_filename_component(name ${src} NAME_WE)
    add_executable(${name} ${src})
    target_link_libraries(${name} PRIVATE redu_test_support)
    target_compile_options(${name} PRIVATE -Wall -Wextra -Wno-unused-parameter ${REDU_SAN_FLAGS})
    target_compile_definitions(${name} PRIVATE REDU_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}" _GNU_SOURCE)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 600)
endforeach()

# The repository's own rules (no em or en dashes, nothing internal), as the other redu SDKs check theirs.
add_test(NAME repo_rules COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/repo_rules.sh ${PROJECT_SOURCE_DIR})

# Every C and C++ example of the README and of docs/reference.md builds and links.
string(JOIN " " REDU_SAN_FLAGS_TEXT ${REDU_SAN_FLAGS})
add_test(NAME readme_examples COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/readme_examples.sh ${PROJECT_SOURCE_DIR}
         $<TARGET_FILE:redu_sandbox_static> "${REDU_SAN_FLAGS_TEXT}")
