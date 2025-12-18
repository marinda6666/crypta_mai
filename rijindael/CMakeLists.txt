cmake_minimum_required(VERSION 3.10)
project(Rijndael_Crypto_Lab)

# Устанавливаем стандарт C++
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Добавляем директорию include для поиска заголовочных файлов
include_directories(${CMAKE_SOURCE_DIR}/include)

# Исходные файлы для библиотеки
set(LIBRARY_SOURCES
    # Galois Field (Задание 1)
    src/galois_field.cpp
    
    # Rijndael components (Задание 2)
    src/rijndael_cipher.cpp
    src/rijndael_key_schedule.cpp
    src/rijndael_round_function.cpp
    
    # CipherContext для работы с режимами шифрования
    src/cipher_context.cpp
)

# Заголовочные файлы
set(LIBRARY_HEADERS
    include/galois_field.h
    include/rijndael_cipher.h
    include/rijndael_key_schedule.h
    include/rijndael_round_function.h
    include/interfaces.h
    include/cipher_context.h
)

# Создаём статическую библиотеку
add_library(crypto_lib STATIC ${LIBRARY_SOURCES} ${LIBRARY_HEADERS})

# Тестовый исполняемый файл для Rijndael
add_executable(test_rijndael test_rijndael.cpp)
target_link_libraries(test_rijndael crypto_lib)

# Опционально: добавляем флаги компиляции для отладки и предупреждений
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(crypto_lib PRIVATE -Wall -Wextra -pedantic)
    target_compile_options(test_rijndael PRIVATE -Wall -Wextra -pedantic)
elseif(MSVC)
    target_compile_options(crypto_lib PRIVATE /W4)
    target_compile_options(test_rijndael PRIVATE /W4)
endif()

# Устанавливаем выходную директорию для исполняемых файлов
set_target_properties(test_rijndael PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)

# Устанавливаем выходную директорию для библиотек
set_target_properties(crypto_lib PROPERTIES
    ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
)

# Опция для сборки в режиме Release по умолчанию
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ compiler: ${CMAKE_CXX_COMPILER_ID}")
