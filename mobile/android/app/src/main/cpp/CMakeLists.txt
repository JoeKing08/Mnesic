cmake_minimum_required(VERSION 3.22.1)
project(mnesic_node_bridge)

set(NODEJS_MOBILE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../libs/nodejs-mobile")

add_library(libnode SHARED IMPORTED)
set_target_properties(libnode PROPERTIES
    IMPORTED_LOCATION "${NODEJS_MOBILE_DIR}/bin/${ANDROID_ABI}/libnode.so"
)

add_library(mnesic_node_bridge SHARED native-lib.cpp)

target_include_directories(mnesic_node_bridge PRIVATE
    "${NODEJS_MOBILE_DIR}/include/node"
)

find_library(log-lib log)

target_link_libraries(mnesic_node_bridge
    libnode
    ${log-lib}
)
