cmake_minimum_required(VERSION 3.10)
project(CryptographyProject VERSION 1.0 LANGUAGES CXX)

# Устанавливаем стандарт C++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Опции компиляции
if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -pedantic)
endif()

# Включаем директории с заголовочными файлами
include_directories(${CMAKE_SOURCE_DIR}/include)

# Библиотека Diffie-Hellman + RC4
add_library(diffie_hellman STATIC
    src/diffie_hellman.cpp
    src/rc4.cpp          # реализация RC4
)
target_include_directories(diffie_hellman PUBLIC include)

# Тест Diffie-Hellman
add_executable(test_diffie_hellman
    tests/test_diffie_hellman.cpp
)
target_link_libraries(test_diffie_hellman PRIVATE diffie_hellman)

# Включаем поддержку тестов
enable_testing()
add_test(NAME DiffieHellmanTest COMMAND test_diffie_hellman)

# Цель для запуска всех тестов
add_custom_target(run_all_tests
    COMMAND test_diffie_hellman
    COMMENT "Running all tests..."
)

# Вывод информации о конфигурации
message(STATUS "Project: ${PROJECT_NAME}")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Build Type: ${CMAKE_BUILD_TYPE}")
