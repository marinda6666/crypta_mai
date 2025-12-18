cmake_minimum_required(VERSION 3.10)
project(CryptoLab2)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Задание 3
add_executable(lab2_task3
    main_task3.cpp
    src/MathService.cpp
    src/BasePrimalityTest.cpp
    src/FermatTest.cpp
    src/SolovayStrassenTest.cpp
    src/MillerRabinTest.cpp
    src/RSAService.cpp
)
# Задание 4
add_executable(lab2_task4
    main_task4.cpp
    src/MathService.cpp
    src/BasePrimalityTest.cpp
    src/FermatTest.cpp
    src/SolovayStrassenTest.cpp
    src/MillerRabinTest.cpp
    src/RSAService.cpp
    src/WienerAttack.cpp
)
# Добавляем директорию с заголовочными файлами
target_include_directories(lab2_task3 PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_include_directories(lab2_task4 PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

