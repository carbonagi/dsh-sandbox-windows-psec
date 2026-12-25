cmake_minimum_required(VERSION 3.20)
project(psec_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
  message(FATAL_ERROR "psec_native is only supported on Windows 11")
endif()

if(NOT DEFINED NODE_ADDON_API_DIR OR "${NODE_ADDON_API_DIR}" STREQUAL "")
  execute_process(
    COMMAND node -p "require('node-addon-api').include"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
    OUTPUT_VARIABLE NODE_ADDON_API_DIR
    OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE NODE_ADDON_API_RESULT
  )
  if(NOT NODE_ADDON_API_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to resolve node-addon-api include directory")
  endif()
endif()
string(REPLACE "\"" "" NODE_ADDON_API_DIR "${NODE_ADDON_API_DIR}")

add_library(${PROJECT_NAME} SHARED
  src/addon.cpp
  src/psec_api.cpp
  src/psec_flatbuffer.cpp
  src/process_launch.cpp
  ${CMAKE_JS_SRC}
)

set_target_properties(${PROJECT_NAME} PROPERTIES
  PREFIX ""
  SUFFIX ".node"
)

target_include_directories(${PROJECT_NAME} PRIVATE
  ${CMAKE_JS_INC}
  "${NODE_ADDON_API_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(${PROJECT_NAME} PRIVATE
  UNICODE
  _UNICODE
  WIN32_LEAN_AND_MEAN
  NOMINMAX
  NAPI_VERSION=8
  NAPI_CPP_EXCEPTIONS
)

if(MSVC)
  target_compile_options(${PROJECT_NAME} PRIVATE
    /W4
    /EHsc
    /utf-8
    /permissive-
  )
endif()

target_link_libraries(${PROJECT_NAME} PRIVATE
  ${CMAKE_JS_LIB}
  kernel32
  advapi32
  userenv
)

if(MSVC AND CMAKE_JS_NODELIB_DEF AND CMAKE_JS_NODELIB_TARGET)
  set(_NODELIB_FLAGS ${CMAKE_STATIC_LINKER_FLAGS})
  separate_arguments(_NODELIB_FLAGS)
  execute_process(
    COMMAND "${CMAKE_AR}" "/def:${CMAKE_JS_NODELIB_DEF}" "/out:${CMAKE_JS_NODELIB_TARGET}" ${_NODELIB_FLAGS}
    RESULT_VARIABLE NODELIB_RESULT
  )
  if(NOT NODELIB_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to generate node.lib from ${CMAKE_JS_NODELIB_DEF}")
  endif()
endif()
