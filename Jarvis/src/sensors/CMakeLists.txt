add_library(jarvis_sensors
    network_sensor.cpp
    endpoint_sensor.cpp
    log_sensor.cpp
    cloud_sensor.cpp
    identity_sensor.cpp
)

target_include_directories(jarvis_sensors PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../core
)

target_link_libraries(jarvis_sensors PUBLIC jarvis_core)

if(WIN32)
    target_link_libraries(jarvis_sensors PUBLIC
        ws2_32
        iphlpapi
        wintrust
        crypt32
        advapi32
        ntdll
        winhttp
        wevtapi
    )
endif()
