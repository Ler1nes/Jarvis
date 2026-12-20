add_library(jarvis_core
    event_bus.cpp
    config.cpp
    logger.cpp
    crypto.cpp
    queue.cpp
)

target_include_directories(jarvis_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

if(WIN32)
    target_link_libraries(jarvis_core PUBLIC bcrypt winhttp ws2_32)
endif()