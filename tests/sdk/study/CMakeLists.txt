# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.10...3.21)
project(OutsideConsumer LANGUAGES C CXX)
# Only the explicitly supplied relocated prefix may satisfy this fixture.
find_package(USKStudy CONFIG REQUIRED PATHS "${STUDY_PREFIX}" NO_DEFAULT_PATH)
add_executable(stock stock.c)
target_link_libraries(stock PRIVATE USKStudy::Select)
set_target_properties(stock PROPERTIES
  C_STANDARD 90 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
add_executable(external external.cpp)
target_link_libraries(external PRIVATE USKStudy::Select)
set_target_properties(external PROPERTIES
  CXX_STANDARD 98 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
enable_testing()
add_test(NAME stock COMMAND stock)
add_test(NAME external COMMAND external)
