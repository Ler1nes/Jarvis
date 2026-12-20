add_library(jarvis_features
    feature_extractor.cpp
    normalizer.cpp
    aggregator.cpp
)

target_include_directories(jarvis_features PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../core
    ${CMAKE_CURRENT_SOURCE_DIR}/../sensors
)

target_link_libraries(jarvis_features PUBLIC jarvis_sensors)
