#include "rc5_cipher.h"
#include "cipher_context.h"
#include <iostream>
#include <iomanip>
#include <cassert>
#include <vector>
#include <string>
#include <fstream>
#include <filesystem>
#include <chrono>
#include <algorithm>

namespace fs = std::filesystem;

void print_hex(const std::string& label, const std::vector<uint8_t>& data, size_t max_bytes = 32) {
    std::cout << label << ": ";
    size_t limit = std::min(data.size(), max_bytes);
    for (size_t i = 0; i < limit; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]);
    }
    if (data.size() > max_bytes) {
        std::cout << "... (+" << (data.size() - max_bytes) << " bytes)";
    }
    std::cout << std::dec << std::endl;
}

std::vector<uint8_t> read_file(const std::string& filepath) {
    std::ifstream file(filepath, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open file: " + filepath);
    }

    std::vector<uint8_t> data(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>()
    );
    file.close();
    return data;
}

void write_file(const std::string& filepath, const std::vector<uint8_t>& data) {
    fs::path path(filepath);
    if (path.has_parent_path()) {
        fs::create_directories(path.parent_path());
    }

    std::ofstream file(filepath, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot write file: " + filepath);
    }

    file.write(reinterpret_cast<const char*>(data.data()), data.size());
    file.close();
}

void print_time_stats(const std::string& operation, double time_ms, size_t data_size) {
    double throughput_mb_s = (data_size / 1024.0 / 1024.0) / (time_ms / 1000.0);
    std::cout << "  " << operation << ": " 
              << std::fixed << std::setprecision(2) << time_ms << " ms "
              << "(" << std::setprecision(2) << throughput_mb_s << " MB/s)" << std::endl;
}

void test_rc5_basic() {
    std::cout << "\n=== Test 1: RC5 Basic Encryption ===\n";
    RC5Cipher cipher;
    std::vector<uint8_t> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    std::vector<uint8_t> plaintext = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    };

    print_hex("Key", key);
    print_hex("Plaintext", plaintext);

    cipher.set_encryption_key(key);
    auto ciphertext = cipher.encrypt_block(plaintext);
    print_hex("Ciphertext", ciphertext);

    cipher.set_decryption_key(key);
    auto decrypted = cipher.decrypt_block(ciphertext);
    print_hex("Decrypted", decrypted);

    assert(plaintext == decrypted);
    std::cout << "✓ Basic test passed!\n";
}

void test_image_encryption(const std::string& input_path) {
    std::cout << "\n=== Test 2: Image File Encryption - All Modes ===\n";

    if (!fs::exists(input_path)) {
        std::cout << "❌ File not found: " << input_path << "\n";
        std::cout << "Please place an image.jpg in tests/input/ directory\n";
        return;
    }

    auto cipher = std::make_shared<RC5Cipher>();
    std::vector<uint8_t> key = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    std::vector<uint8_t> iv = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    std::cout << "Reading file: " << input_path << "\n";
    auto original_data = read_file(input_path);
    std::cout << "File size: " << original_data.size() << " bytes ("
              << std::fixed << std::setprecision(2) 
              << (original_data.size() / 1024.0) << " KB)\n";
    print_hex("First 32 bytes", original_data, 32);

    fs::create_directories("../tests/output");

    std::vector<std::pair<CipherMode, std::string>> modes = {
        {CipherMode::ECB, "ECB"},
        {CipherMode::CBC, "CBC"},
        {CipherMode::PCBC, "PCBC"},
        {CipherMode::CFB, "CFB"},
        {CipherMode::OFB, "OFB"},
        {CipherMode::CTR, "CTR"},
        {CipherMode::RANDOM_DELTA, "RANDOM_DELTA"}
    };

    std::cout << "\n" << std::string(70, '=') << "\n";
    std::cout << std::left << std::setw(15) << "Mode" 
              << std::setw(15) << "Encrypt (ms)"
              << std::setw(15) << "Decrypt (ms)"
              << std::setw(15) << "Total (ms)"
              << "Status" << "\n";
    std::cout << std::string(70, '=') << "\n";

    for (const auto& [mode, name] : modes) {
        try {
            CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);

            // Шифрование
            auto enc_start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> encrypted;
            ctx.encrypt(original_data, encrypted);
            auto enc_end = std::chrono::high_resolution_clock::now();
            double enc_time = std::chrono::duration<double, std::milli>(enc_end - enc_start).count();

            // Сохраняем зашифрованный файл
            std::string encrypted_path = "../tests/output/image_" + name + ".enc";
            write_file(encrypted_path, encrypted);

            // Расшифрование
            auto dec_start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> decrypted;
            ctx.decrypt(encrypted, decrypted);
            auto dec_end = std::chrono::high_resolution_clock::now();
            double dec_time = std::chrono::duration<double, std::milli>(dec_end - dec_start).count();

            double total_time = enc_time + dec_time;

            // Проверяем корректность
            bool success = (original_data == decrypted);

            // Выводим результаты в табличном формате
            std::cout << std::left << std::setw(15) << name
                      << std::setw(15) << std::fixed << std::setprecision(2) << enc_time
                      << std::setw(15) << std::fixed << std::setprecision(2) << dec_time
                      << std::setw(15) << std::fixed << std::setprecision(2) << total_time
                      << (success ? "✓ PASS" : "❌ FAIL") << "\n";

            if (success) {
                std::string decrypted_path = "../tests/output/image_" + name + "_decrypted.jpg";
                write_file(decrypted_path, decrypted);
            } else {
                std::cout << "  ⚠ Size mismatch: original=" << original_data.size() 
                          << ", decrypted=" << decrypted.size() << "\n";
            }

        } catch (const std::exception& e) {
            std::cout << std::left << std::setw(15) << name
                      << std::setw(45) << "Exception"
                      << "❌ ERROR\n";
            std::cout << "  Error: " << e.what() << "\n";
        }
    }

    std::cout << std::string(70, '=') << "\n";
}

void test_parallel_modes_detailed(const std::string& input_path) {
    std::cout << "\n=== Test 3: Parallel Modes - Detailed Analysis ===\n";

    if (!fs::exists(input_path)) {
        std::cout << "❌ File not found: " << input_path << "\n";
        return;
    }

    auto cipher = std::make_shared<RC5Cipher>();
    std::vector<uint8_t> key = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    std::vector<uint8_t> iv = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    auto original_data = read_file(input_path);
    std::cout << "Analyzing parallel modes on " 
              << std::fixed << std::setprecision(2)
              << (original_data.size() / 1024.0) << " KB file\n\n";

    struct ModeInfo {
        CipherMode mode;
        std::string name;
        std::string description;
        std::string parallel_feature;
    };

    std::vector<ModeInfo> parallel_modes = {
        {CipherMode::CTR, "CTR", "Counter Mode", "Fully parallel encrypt/decrypt"},
        {CipherMode::OFB, "OFB", "Output Feedback", "Parallel keystream generation"},
        {CipherMode::CFB, "CFB", "Cipher Feedback", "Parallel decryption only"}
    };

    for (const auto& mode_info : parallel_modes) {
        std::cout << "\n--- " << mode_info.name << " (" << mode_info.description << ") ---\n";
        std::cout << "Parallel feature: " << mode_info.parallel_feature << "\n";

        CipherContext ctx(cipher, key, mode_info.mode, PaddingMode::PKCS7, iv);

        // Шифрование
        auto enc_start = std::chrono::high_resolution_clock::now();
        std::vector<uint8_t> encrypted;
        ctx.encrypt(original_data, encrypted);
        auto enc_end = std::chrono::high_resolution_clock::now();

        // Расшифрование
        auto dec_start = std::chrono::high_resolution_clock::now();
        std::vector<uint8_t> decrypted;
        ctx.decrypt(encrypted, decrypted);
        auto dec_end = std::chrono::high_resolution_clock::now();

        double enc_time = std::chrono::duration<double, std::milli>(enc_end - enc_start).count();
        double dec_time = std::chrono::duration<double, std::milli>(dec_end - dec_start).count();

        print_time_stats("Encryption", enc_time, original_data.size());
        print_time_stats("Decryption", dec_time, original_data.size());

        bool success = (original_data == decrypted);
        std::cout << "Verification: " << (success ? "✓ PASS" : "❌ FAIL") << "\n";

        if (!success) {
            std::cout << "⚠ Data corruption detected!\n";
            std::cout << "  Original size: " << original_data.size() << " bytes\n";
            std::cout << "  Decrypted size: " << decrypted.size() << " bytes\n";
        }
    }
}

void test_cfb_partial_blocks() {
    std::cout << "\n=== Test 4: CFB Mode - Partial Block Handling ===\n";
    std::cout << "Testing CFB with non-block-aligned sizes (critical test)\n\n";

    auto cipher = std::make_shared<RC5Cipher>();
    std::vector<uint8_t> key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    std::vector<uint8_t> iv = {
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0
    };

    std::vector<size_t> test_sizes = {1, 3, 5, 7, 8, 9, 15, 16, 17, 23, 32, 33};

    std::cout << "Block size: 8 bytes\n";
    std::cout << std::string(60, '-') << "\n";
    std::cout << std::left << std::setw(12) << "Size (B)"
              << std::setw(15) << "Blocks"
              << std::setw(20) << "Time (μs)"
              << "Result" << "\n";
    std::cout << std::string(60, '-') << "\n";

    int passed = 0, failed = 0;

    for (size_t size : test_sizes) {
        std::vector<uint8_t> data(size);
        for (size_t i = 0; i < size; ++i) {
            data[i] = static_cast<uint8_t>((i * 7 + 13) & 0xFF);
        }

        CipherContext ctx(cipher, key, CipherMode::CFB, PaddingMode::PKCS7, iv);

        auto start = std::chrono::high_resolution_clock::now();
        std::vector<uint8_t> encrypted, decrypted;
        ctx.encrypt(data, encrypted);
        ctx.decrypt(encrypted, decrypted);
        auto end = std::chrono::high_resolution_clock::now();

        auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();

        bool success = (data == decrypted);
        if (success) passed++; else failed++;

        std::string blocks_info = std::to_string(size / 8);
        if (size % 8 != 0) {
            blocks_info += " + " + std::to_string(size % 8) + "B";
        }

        std::cout << std::left << std::setw(12) << size
                  << std::setw(15) << blocks_info
                  << std::setw(20) << duration
                  << (success ? "✓ PASS" : "❌ FAIL");

        if (!success) {
            std::cout << " (got " << decrypted.size() << " bytes)";
        }
        std::cout << "\n";
    }

    std::cout << std::string(60, '-') << "\n";
    std::cout << "Summary: " << passed << " passed, " << failed << " failed\n";
}

void test_mode_comparison() {
    std::cout << "\n=== Test 5: Sequential vs Parallel Modes ===\n";
    std::cout << "Comparing same plaintext encrypted with different modes\n\n";

    auto cipher = std::make_shared<RC5Cipher>();
    std::vector<uint8_t> key(16, 0x42);
    std::vector<uint8_t> iv(8, 0x13);

    std::string plaintext = "AAAAAAAAAAAAAAAA";  // 16 байт - одинаковые блоки
    std::vector<uint8_t> pt(plaintext.begin(), plaintext.end());

    std::cout << "Plaintext: '" << plaintext << "' (repeating pattern)\n";
    std::cout << "This demonstrates why ECB is insecure\n\n";

    struct TestMode {
        CipherMode mode;
        std::string name;
        std::string type;
    };

    std::vector<TestMode> modes = {
        {CipherMode::ECB, "ECB", "Sequential"},
        {CipherMode::CBC, "CBC", "Sequential"},
        {CipherMode::CTR, "CTR", "Parallel"},
        {CipherMode::OFB, "OFB", "Parallel"}
    };

    for (const auto& m : modes) {
        CipherContext ctx(cipher, key, m.mode, PaddingMode::PKCS7, 
                         m.mode == CipherMode::ECB ? std::vector<uint8_t>() : iv);

        std::vector<uint8_t> encrypted;
        ctx.encrypt(pt, encrypted);

        std::cout << m.name << " (" << m.type << "): ";
        print_hex("", encrypted, 24);

        // Для ECB проверяем, что одинаковые блоки дают одинаковый результат
        if (m.mode == CipherMode::ECB && encrypted.size() >= 16) {
            bool blocks_identical = std::equal(
                encrypted.begin(), encrypted.begin() + 8,
                encrypted.begin() + 8, encrypted.begin() + 16
            );
            std::cout << "  → First 2 blocks are " 
                      << (blocks_identical ? "IDENTICAL ⚠" : "different ✓") << "\n";
        }
    }

    std::cout << "\nConclusion: ECB reveals patterns, parallel modes hide them\n";
}

void test_performance_summary(const std::string& input_path) {
    std::cout << "\n=== Test 6: Performance Summary ===\n";

    if (!fs::exists(input_path)) {
        std::cout << "❌ File not found: " << input_path << "\n";
        return;
    }

    auto cipher = std::make_shared<RC5Cipher>();
    std::vector<uint8_t> key = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    std::vector<uint8_t> iv = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    auto original_data = read_file(input_path);
    double file_size_mb = original_data.size() / (1024.0 * 1024.0);

    std::cout << "File: " << input_path << "\n";
    std::cout << "Size: " << std::fixed << std::setprecision(2) << file_size_mb << " MB\n\n";

    std::vector<std::pair<CipherMode, std::string>> all_modes = {
        {CipherMode::ECB, "ECB"},
        {CipherMode::CBC, "CBC"},
        {CipherMode::PCBC, "PCBC"},
        {CipherMode::CFB, "CFB"},
        {CipherMode::OFB, "OFB"},
        {CipherMode::CTR, "CTR"}
    };

    std::cout << "Ranking by total time (encrypt + decrypt):\n";
    std::cout << std::string(65, '-') << "\n";

    std::vector<std::tuple<std::string, double, double, double>> results;

    for (const auto& [mode, name] : all_modes) {
        try {
            CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);

            auto enc_start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> encrypted;
            ctx.encrypt(original_data, encrypted);
            auto enc_end = std::chrono::high_resolution_clock::now();

            auto dec_start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> decrypted;
            ctx.decrypt(encrypted, decrypted);
            auto dec_end = std::chrono::high_resolution_clock::now();

            double enc_time = std::chrono::duration<double, std::milli>(enc_end - enc_start).count();
            double dec_time = std::chrono::duration<double, std::milli>(dec_end - dec_start).count();
            double total_time = enc_time + dec_time;

            results.push_back({name, enc_time, dec_time, total_time});
        } catch (...) {
        
        }
    }

    // Сортируем по общему времени
    std::sort(results.begin(), results.end(), 
              [](const auto& a, const auto& b) { return std::get<3>(a) < std::get<3>(b); });

    int rank = 1;
    for (const auto& [name, enc_time, dec_time, total_time] : results) {
        double throughput = (file_size_mb * 2) / (total_time / 1000.0);  // MB/s для encrypt+decrypt

        std::cout << "#" << rank++ << " " << std::left << std::setw(12) << name
                  << " Total: " << std::setw(8) << std::fixed << std::setprecision(2) << total_time << " ms"
                  << " (" << std::setprecision(2) << throughput << " MB/s)\n";
    }

    std::cout << std::string(65, '-') << "\n";
}

int main() {
    try {
        std::cout << "===================================\n";
        std::cout << "RC5 Cipher Test Suite\n";
        std::cout << "Complete Performance Analysis\n";
        std::cout << "===================================\n";

        const std::string image_path = "../tests/input/image.jpg";

        // Тест 1: Базовая функциональность
        test_rc5_basic();

        // Тест 2: Все режимы с временем
        test_image_encryption(image_path);

        // Тест 3: Детальный анализ параллельных режимов
        test_parallel_modes_detailed(image_path);

        // Тест 4: CFB с частичными блоками
        test_cfb_partial_blocks();

        // Тест 5: Сравнение режимов
        test_mode_comparison();

        // Тест 6: Итоговая производительность
        test_performance_summary(image_path);

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n❌ Test suite failed: " << e.what() << "\n";
        return 1;
    }
}