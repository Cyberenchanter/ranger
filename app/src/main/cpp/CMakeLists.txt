
# For more information about using CMake with Android Studio, read the
# documentation: https://d.android.com/studio/projects/add-native-code.html.
# For more examples on how to use CMake, see https://github.com/android/ndk-samples.

# Sets the minimum CMake version required for this project.
cmake_minimum_required(VERSION 3.22.1)

# Declares the project name. The project name can be accessed via ${ PROJECT_NAME},
# Since this is the top level CMakeLists.txt, the project name is also accessible
# with ${CMAKE_PROJECT_NAME} (both CMake variables are in-sync within the top level
# build script scope).
project("ranger")

# Find OpenSSL libraries
set(OPENSSL_ROOT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../sslLibs)
set(OPENSSL_INCLUDE_DIR ${OPENSSL_ROOT_DIR}/include)

# Add your pre-compiled static openssl libraries
add_library(crypto STATIC IMPORTED)
set_target_properties(crypto PROPERTIES IMPORTED_LOCATION
        ${CMAKE_CURRENT_SOURCE_DIR}/../../sslLibs/lib/libcrypto.a)

add_library(ssl STATIC IMPORTED)
set_target_properties(ssl PROPERTIES IMPORTED_LOCATION
        ${CMAKE_CURRENT_SOURCE_DIR}/../../sslLibs/lib/libssl.a)

add_library(oqs STATIC IMPORTED)
set_target_properties(oqs PROPERTIES IMPORTED_LOCATION
        ${CMAKE_CURRENT_SOURCE_DIR}/../../sslLibs/lib/liboqs.a)

add_library(oqsprovider STATIC IMPORTED)
set_target_properties(oqsprovider PROPERTIES IMPORTED_LOCATION
        ${CMAKE_CURRENT_SOURCE_DIR}/../../sslLibs/lib/liboqsprovider.a)

# Create the native library
add_library(${CMAKE_PROJECT_NAME} SHARED
        # List C/C++ source files with relative paths to this CMakeLists.txt.
        ranger.cpp
        ranger_crypto_jni.cpp)

target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE ${OPENSSL_INCLUDE_DIR})

target_link_libraries(${CMAKE_PROJECT_NAME}
        # List libraries link to the target library
        oqsprovider
        oqs
        ssl
        crypto
        android
        log
        )
