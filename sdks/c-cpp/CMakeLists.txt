cmake_minimum_required(VERSION 3.20)
project(hyperii_c_cpp_sdk VERSION 3.0.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 20)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../../crates/hyperii-ffi/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(test_c_abi test_c_abi.c)
