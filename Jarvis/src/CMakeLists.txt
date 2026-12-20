cmake_minimum_required(VERSION 3.25)
project(Jarvis VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /permissive- /Zc:__cplusplus /Zc:preprocessor /utf-8)
    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        add_compile_options(/O2)
    endif()
endif()

add_subdirectory(core)
add_subdirectory(sensors)
add_subdirectory(features)
add_subdirectory(ml)

add_executable(jarvis main.cpp)
target_link_libraries(jarvis PRIVATE jarvis_core jarvis_sensors jarvis_features jarvis_ml)
