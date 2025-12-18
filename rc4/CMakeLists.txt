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


# Библиотека RC4
add_library(rc4 STATIC
    src/rc4.cpp
)
target_include_directories(rc4 PUBLIC include)



# Тест RC4
add_executable(test_rc4
    tests/test_rc4.cpp
)
target_link_libraries(test_rc4 PRIVATE rc4)

# Включаем поддержку тестов
enable_testing()
add_test(NAME RC4Test COMMAND test_rc4)

# Вывод информации о конфигурации
message(STATUS "Project: ${PROJECT_NAME}")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Build Type: ${CMAKE_BUILD_TYPE}")
