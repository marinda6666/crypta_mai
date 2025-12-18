cmake_minimum_required(VERSION 3.10)
project(des_crypto)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Включаем папку include
include_directories(include)

# Общие источники (библиотечные файлы)
set(LIB_SOURCES
    src/bit_utils.cpp
    src/cipher_context.cpp
    src/des_key_schedule.cpp
    src/des_round_function.cpp
    src/feistel_network.cpp
    src/des_cipher.cpp
    src/deal_key_schedule.cpp
    src/deal_round_function.cpp
    src/deal_cipher.cpp
    src/rc5_cipher.cpp
    src/triple_des_cipher.cpp
)

# Первый исполняемый файл (DEAL)
add_executable(deal deal.cpp ${LIB_SOURCES})
target_link_libraries(deal pthread)

# Второй исполняемый файл (DES)
add_executable(des des.cpp ${LIB_SOURCES})
target_link_libraries(des pthread)

# Третий исполняемый файл (RC5)
add_executable(rc5 rc5.cpp ${LIB_SOURCES})
target_link_libraries(rc5 pthread)

# Triple DES
add_executable(tripledes tripledes.cpp ${LIB_SOURCES})
target_link_libraries(tripledes pthread)
