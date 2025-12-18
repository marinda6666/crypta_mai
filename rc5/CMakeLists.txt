cmake_minimum_required(VERSION 3.10)
project(des_crypto)


set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)


include_directories(include)


set(LIB_SOURCES
    src/cipher_context.cpp
    src/rc5_cipher.cpp
)



add_executable(rc5 rc5.cpp ${LIB_SOURCES})
