add_library(jarvis_ml
    inference_engine.cpp
    models/anomaly_detector.cpp
    models/malware_classifier.cpp
    models/phishing_detector.cpp
    models/ueba_model.cpp
    models/ddos_detector.cpp
    models/feature_store.cpp
)

target_include_directories(jarvis_ml PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/models
    ${CMAKE_CURRENT_SOURCE_DIR}/../core
    ${CMAKE_CURRENT_SOURCE_DIR}/../sensors
    ${CMAKE_CURRENT_SOURCE_DIR}/../features
)

target_link_libraries(jarvis_ml PUBLIC jarvis_features)
