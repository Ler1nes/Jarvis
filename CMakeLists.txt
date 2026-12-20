cmake_minimum_required(VERSION 3.20)
project(Jarvis LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/*.cpp"
)
list(FILTER SOURCES EXCLUDE REGEX "/tests/")

if(NOT SOURCES)
    message(FATAL_ERROR "No .cpp files found under Jarvis/src/")
endif()

add_executable(jarvis ${SOURCES})

target_include_directories(jarvis PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/core
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/sensors
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/features
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/ml
    ${CMAKE_CURRENT_SOURCE_DIR}/Jarvis/src/ml/models
)

if(MSVC)
    target_compile_options(jarvis PRIVATE /W4 /utf-8 /permissive- /Zc:__cplusplus /Zc:preprocessor)
endif()

if(WIN32)
    target_link_libraries(jarvis PRIVATE
        bcrypt
        winhttp
        ws2_32
        iphlpapi
        wintrust
        crypt32
        advapi32
        ntdll
        wevtapi
    )
endif()
