#include "triple_des_cipher.h"
#include "cipher_context.h"
#include <iostream>
#include <iomanip>
#include <cassert>
#include <vector>
#include <cstring>
#include <fstream>
#include <chrono>
#include <filesystem>
#include <ios>

namespace fs = std::filesystem;

// Вспомогательная функция для вывода байтов в hex
void print_hex(const std::string& label, const std::vector<uint8_t>& data) {
    std::cout << label << ": ";
    size_t limit = std::min(data.size(), size_t(16));
    for (size_t i = 0; i < limit; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]) << " ";
    }
    if (data.size() > 16) {
        std::cout << "... (" << std::dec << data.size() << " bytes total)";
    }
    std::cout << std::dec << std::endl;
}

// Чтение файла в вектор байтов
std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open file: " + path);
    }
    return std::vector<uint8_t>(
        std::istreambuf_iterator<char>(file),
        std::istreambuf_iterator<char>()
    );
}

// Запись вектора байтов в файл
void write_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot create file: " + path);
    }
    file.write(reinterpret_cast<const char*>(data.data()), data.size());
}

// Тест 1: Базовое шифрование/расшифрование одного блока
void test_basic_encryption_decryption() {
    std::cout << "\n=== Test 1: Basic Encryption/Decryption ===" << std::endl;

    auto cipher = std::make_shared<TripleDESCipher>();

    std::vector<uint8_t> key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67
    };

    std::vector<uint8_t> plaintext = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };

    cipher->set_encryption_key(key);
    auto ciphertext = cipher->encrypt_block(plaintext);
    
    cipher->set_decryption_key(key);
    auto decrypted = cipher->decrypt_block(ciphertext);

    print_hex("Plaintext ", plaintext);
    print_hex("Ciphertext", ciphertext);
    print_hex("Decrypted ", decrypted);

    assert(plaintext == decrypted);
    std::cout << "✓ Basic encryption/decryption test PASSED" << std::endl;
}

// Тест 2: Проверка с двумя ключами (K1 = K3)
void test_two_key_mode() {
    std::cout << "\n=== Test 2: Two-Key Mode (K1=K3) ===" << std::endl;

    auto cipher = std::make_shared<TripleDESCipher>();

    std::vector<uint8_t> key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };

    std::vector<uint8_t> plaintext = {
        0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x21, 0x21
    };

    cipher->set_encryption_key(key);
    auto ciphertext = cipher->encrypt_block(plaintext);
    
    cipher->set_decryption_key(key);
    auto decrypted = cipher->decrypt_block(ciphertext);

    print_hex("Plaintext ", plaintext);
    print_hex("Ciphertext", ciphertext);
    print_hex("Decrypted ", decrypted);

    assert(plaintext == decrypted);
    std::cout << "✓ Two-key mode test PASSED" << std::endl;
}

// Тест 3-9: Тесты всех режимов на изображении
void test_mode_on_image(
    const std::string& mode_name,
    CipherMode mode,
    const std::string& input_path,
    const std::string& output_dir
) {
    std::cout << "\n=== Test: " << mode_name << " Mode on Image ===" << std::endl;

    // Создаем выходную директорию если не существует
    fs::create_directories(output_dir);

    auto cipher = std::make_shared<TripleDESCipher>();
    
    std::vector<uint8_t> key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67
    };

    std::vector<uint8_t> iv = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF
    };

    // Читаем входное изображение
    std::vector<uint8_t> original;
    try {
        original = read_file(input_path);
    } catch (const std::exception& e) {
        std::cout << "⚠ Warning: Cannot read " << input_path 
                  << " - " << e.what() << std::endl;
        std::cout << "⊘ Test SKIPPED" << std::endl;
        return;
    }

    std::cout << "Image size: " << original.size() << " bytes" << std::endl;

    // Создаем контекст шифрования
    CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);

    // Шифруем
    auto start_encrypt = std::chrono::high_resolution_clock::now();
    std::vector<uint8_t> encrypted;
    ctx.encrypt(original, encrypted);
    auto end_encrypt = std::chrono::high_resolution_clock::now();
    auto encrypt_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        end_encrypt - start_encrypt
    );

    // Расшифровываем
    auto start_decrypt = std::chrono::high_resolution_clock::now();
    std::vector<uint8_t> decrypted;
    ctx.decrypt(encrypted, decrypted);
    auto end_decrypt = std::chrono::high_resolution_clock::now();
    auto decrypt_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        end_decrypt - start_decrypt
    );

    // Сохраняем зашифрованное изображение
    std::string encrypted_path = output_dir + "/encrypted_" + mode_name + ".bin";
    std::string decrypted_path = output_dir + "/decrypted_" + mode_name + ".jpg";
    
    write_file(encrypted_path, encrypted);
    write_file(decrypted_path, decrypted);

    // Проверяем корректность
    bool success = (original == decrypted);

    std::cout << "Encryption time: " << encrypt_time.count() << " ms" << std::endl;
    std::cout << "Decryption time: " << decrypt_time.count() << " ms" << std::endl;
    std::cout << "Encrypted size: " << encrypted.size() << " bytes" << std::endl;
    std::cout << "Files saved:" << std::endl;
    std::cout << "  - " << encrypted_path << std::endl;
    std::cout << "  - " << decrypted_path << std::endl;

    assert(success);
    std::cout << "✓ " << mode_name << " mode test PASSED" << std::endl;
}

// Тест всех режимов
void test_all_modes_on_image() {
    const std::string input_path = "../tests/input/image.jpg";
    const std::string output_dir = "../tests/output/triple_des";

    std::cout << "\n========================================" << std::endl;
    std::cout << "  Testing All Modes on Image" << std::endl;
    std::cout << "========================================" << std::endl;

    // Проверяем существование входного файла
    if (!fs::exists(input_path)) {
        std::cout << "⚠ Warning: Input file not found: " << input_path << std::endl;
        std::cout << "Creating test directories..." << std::endl;
        fs::create_directories("../tests/input");
        fs::create_directories(output_dir);
        std::cout << "Please place image.jpg in ../tests/input/ directory" << std::endl;
        return;
    }

    // Тестируем все режимы
    test_mode_on_image("ECB", CipherMode::ECB, input_path, output_dir);
    test_mode_on_image("CBC", CipherMode::CBC, input_path, output_dir);
    test_mode_on_image("PCBC", CipherMode::PCBC, input_path, output_dir);
    test_mode_on_image("CFB", CipherMode::CFB, input_path, output_dir);
    test_mode_on_image("OFB", CipherMode::OFB, input_path, output_dir);
    test_mode_on_image("CTR", CipherMode::CTR, input_path, output_dir);
    test_mode_on_image("RANDOM_DELTA", CipherMode::RANDOM_DELTA, input_path, output_dir);
}

// Тест сравнения производительности режимов
void test_performance_comparison() {
    std::cout << "\n=== Test: Performance Comparison ===" << std::endl;

    const std::string input_path = "../tests/input/image.jpg";
    
    if (!fs::exists(input_path)) {
        std::cout << "⊘ Test SKIPPED (no input file)" << std::endl;
        return;
    }

    auto cipher = std::make_shared<TripleDESCipher>();
    std::vector<uint8_t> key(24, 0x42);
    std::vector<uint8_t> iv(8, 0x00);
    
    auto original = read_file(input_path);

    struct ModeResult {
        std::string name;
        long long encrypt_ms;
        long long decrypt_ms;
        size_t encrypted_size;
    };

    std::vector<ModeResult> results;

    std::vector<std::pair<std::string, CipherMode>> modes = {
        {"ECB", CipherMode::ECB},
        {"CBC", CipherMode::CBC},
        {"PCBC", CipherMode::PCBC},
        {"CFB", CipherMode::CFB},
        {"OFB", CipherMode::OFB},
        {"CTR", CipherMode::CTR},
        {"RANDOM_DELTA", CipherMode::RANDOM_DELTA}
    };

    for (const auto& [name, mode] : modes) {
        CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);
        
        auto start = std::chrono::high_resolution_clock::now();
        std::vector<uint8_t> encrypted;
        ctx.encrypt(original, encrypted);
        auto mid = std::chrono::high_resolution_clock::now();
        std::vector<uint8_t> decrypted;
        ctx.decrypt(encrypted, decrypted);
        auto end = std::chrono::high_resolution_clock::now();

        auto encrypt_time = std::chrono::duration_cast<std::chrono::milliseconds>(mid - start);
        auto decrypt_time = std::chrono::duration_cast<std::chrono::milliseconds>(end - mid);

        results.push_back({name, encrypt_time.count(), decrypt_time.count(), encrypted.size()});
    }

    std::cout << "\n" << std::left << std::setfill(' ')
          << std::setw(15) << "Mode"
          << std::right << std::setw(12) << "Encrypt (ms)"
          << std::setw(12) << "Decrypt (ms)"
          << std::setw(15) << "Size (bytes)" << std::endl;

    std::cout << std::string(54, '-') << std::endl;

    for (const auto& result : results) {
        std::cout << std::left  << std::setw(15) << result.name
                << std::right << std::setw(12) << result.encrypt_ms
                << std::setw(12) << result.decrypt_ms
                << std::setw(15) << result.encrypted_size << std::endl;
    }

    std::cout << "✓ Performance comparison completed" << std::endl;
}

int main() {
    std::cout << "======================================" << std::endl;
    std::cout << "  Triple DES Cipher Test Suite" << std::endl;
    std::cout << "======================================" << std::endl;

    try {
        // Базовые тесты
        test_basic_encryption_decryption();
        test_two_key_mode();

        // Тесты всех режимов на изображении
        test_all_modes_on_image();

        // Сравнение производительности
        test_performance_comparison();

        std::cout << "\n======================================" << std::endl;
        std::cout << "  All tests PASSED! ✓" << std::endl;
        std::cout << "======================================" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ Test failed with exception: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
