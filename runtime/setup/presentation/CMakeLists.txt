# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

# Build exactly this study with a C toolchain. No dependency on the v1 SDK.
cmake_minimum_required(VERSION 3.10...3.21)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(USKStudy LANGUAGES C)
  get_property(study_languages GLOBAL PROPERTY ENABLED_LANGUAGES)
  # A Windows C toolchain can also activate its resource compiler.
  if("CXX" IN_LIST study_languages)
    message(FATAL_ERROR "The standalone selector must not require C++")
  endif()
endif()

add_library(usk_study_select STATIC select.c)
add_library(USKStudy::Select ALIAS usk_study_select)
set_target_properties(usk_study_select PROPERTIES
  C_STANDARD 90 C_STANDARD_REQUIRED YES C_EXTENSIONS NO EXPORT_NAME Select)
target_include_directories(usk_study_select PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
  "$<INSTALL_INTERFACE:include>")

# Export only from a standalone build. Never add this to the installed v1 SDK.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  install(TARGETS usk_study_select EXPORT Study ARCHIVE DESTINATION lib)
  install(FILES include/usk_study/select.h DESTINATION include/usk_study)
  install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../../../LICENSE"
          DESTINATION share/licenses/USKStudy)
  install(EXPORT Study FILE USKStudyConfig.cmake NAMESPACE USKStudy::
          DESTINATION lib/cmake/USKStudy)
endif()
