cmake_minimum_required(VERSION 3.16)
project(renaissance_native_engine VERSION 0.1.0 LANGUAGES CXX)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

add_library(renaissance_engine STATIC
    src/engine.cpp
)
target_include_directories(renaissance_engine PUBLIC include)
target_compile_features(renaissance_engine PUBLIC cxx_std_17)
target_link_libraries(renaissance_engine PUBLIC OpenSSL::Crypto)
target_compile_options(renaissance_engine PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_executable(renaissance_engine_tests tests/test_engine.cpp)
    target_link_libraries(renaissance_engine_tests PRIVATE renaissance_engine)
    target_compile_features(renaissance_engine_tests PRIVATE cxx_std_17)
    add_test(NAME renaissance_engine_tests COMMAND renaissance_engine_tests)
endif()

if(BUILD_TESTING)
# A separate test-only build exposes Shamir primitive hooks to the interoperability
# harness. These hooks are not compiled into renaissance_engine.
add_executable(renaissance_shamir_interop_tests
    tests/test_shamir_interop.cpp
    src/engine.cpp
)
target_include_directories(renaissance_shamir_interop_tests PRIVATE include)
target_compile_features(renaissance_shamir_interop_tests PRIVATE cxx_std_17)
target_compile_definitions(renaissance_shamir_interop_tests PRIVATE RENAISSANCE_INTEROP_TESTING)
target_link_libraries(renaissance_shamir_interop_tests PRIVATE OpenSSL::Crypto)
target_compile_options(renaissance_shamir_interop_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
