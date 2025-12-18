#include "cipher_context.h"
#include "deal_cipher.h"
#include "image_utils.h"
#include "des_cipher.h"
#include <iostream>
#include <fstream>
#include <random>
#include <iomanip>


// Helper function to print hex
void print_hex(const std::vector<uint8_t>& data, const std::string& label) {
    std::cout << label << ": ";
    for (size_t i = 0; i < std::min(data.size(), size_t(32)); ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]);
    }
    if (data.size() > 32) std::cout << "...";
    std::cout << std::dec << std::endl;
}

// Структура для хранения результатов тестов
struct BenchmarkResult {
    std::string mode_name;
    double encrypt_time_ms;
    double decrypt_time_ms;
    bool status;
};

// Преобразование enum в строку
std::string get_mode_name(CipherMode mode) {
    switch(mode) {
        case CipherMode::ECB: return "ECB";
        case CipherMode::CBC: return "CBC";
        case CipherMode::PCBC: return "PCBC";
        case CipherMode::CFB: return "CFB";
        case CipherMode::OFB: return "OFB";
        case CipherMode::CTR: return "CTR";
        case CipherMode::RANDOM_DELTA: return "Random Delta";
        default: return "Unknown";
    }
}

void print_hex(const std::vector<uint8_t>& data, size_t limit = 16) {
    size_t count = std::min(data.size(), limit);
    for (size_t i = 0; i < count; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<int>(data[i]) << " ";
    }
    if (data.size() > limit) std::cout << "...";
    std::cout << std::dec << std::endl;
}

// Generate random data
std::vector<uint8_t> generate_random_data(size_t size) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    
    std::vector<uint8_t> data(size);
    for (auto& byte : data) {
        byte = static_cast<uint8_t>(dis(gen));
    }
    return data;
}


// Test DEAL with different modes
void test_deal_cipher() {
    std::cout << "=== Testing DEAL Cipher ===" << std::endl << std::endl;
    
    // Generate random key (128-bit)
    auto key = generate_random_data(16);
    std::cout << "Using 128-bit key" << std::endl;
    
    // Generate random plaintext (multiple blocks)
    auto plaintext = generate_random_data(64);
    print_hex(plaintext, "Original plaintext");
    
    // Test with different modes
    std::vector<CipherMode> modes = {
        CipherMode::ECB,
        CipherMode::CBC,
        CipherMode::CTR,
        CipherMode::OFB
    };
    
    for (auto mode : modes) {
        std::cout << "\n--- Testing mode: ";
        switch(mode) {
            case CipherMode::ECB: std::cout << "ECB"; break;
            case CipherMode::CBC: std::cout << "CBC"; break;
            case CipherMode::CTR: std::cout << "CTR"; break;
            case CipherMode::OFB: std::cout << "OFB"; break;
            default: std::cout << "Other"; break;
        }
        std::cout << " ---" << std::endl;
        
        // Create cipher context
        auto cipher = std::make_shared<DEALCipher>(16); // 128-bit key
        auto iv = generate_random_data(16);
        
        CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);
        
        // Encrypt
        std::vector<uint8_t> ciphertext;
        ctx.encrypt(plaintext, ciphertext);
        print_hex(ciphertext, "Ciphertext");
        
        // Decrypt
        std::vector<uint8_t> decrypted;
        ctx.decrypt(ciphertext, decrypted);
        print_hex(decrypted, "Decrypted");
        
        // Verify
        if (plaintext == decrypted) {
            std::cout << "✓ Encryption/Decryption successful!" << std::endl;
        } else {
            std::cout << "✗ Encryption/Decryption failed!" << std::endl;
        }
    }
}


// Test with different key sizes
void test_deal_key_sizes() {
    std::cout << "\n\n=== Testing DEAL with Different Key Sizes ===" << std::endl << std::endl;
    
    std::vector<int> key_sizes = {16, 24, 32}; // 128, 192, 256 bits
    auto plaintext = generate_random_data(48);
    
    for (auto key_size : key_sizes) {
        std::cout << "--- Testing " << (key_size * 8) << "-bit key ---" << std::endl;
        
        auto key = generate_random_data(key_size);
        auto iv = generate_random_data(16);
        
        auto cipher = std::make_shared<DEALCipher>(key_size);
        CipherContext ctx(cipher, key, CipherMode::CBC, PaddingMode::PKCS7, iv);
        
        std::vector<uint8_t> ciphertext, decrypted;
        ctx.encrypt(plaintext, ciphertext);
        ctx.decrypt(ciphertext, decrypted);
        
        if (plaintext == decrypted) {
            std::cout << "✓ " << (key_size * 8) << "-bit key works correctly" << std::endl;
        } else {
            std::cout << "✗ " << (key_size * 8) << "-bit key failed" << std::endl;
        }
    }
}


int main() {
    std::cout << "=== DEAL Cipher Test (20 bytes) ===" << std::endl << std::endl;
    
    auto cipher = std::make_shared<DEALCipher>(24); // 192-bit key
    std::vector<uint8_t> key = generate_random_data(24); // 24 байта = 192 бита!
    std::vector<uint8_t> iv = generate_random_data(16);  // IV всегда 16 байт для DEAL
    
     std::vector<uint8_t> test_data;
    std::string input_path = "../tests/input/image.jpg";

    try {
        // Попытка прочитать файл
        std::cout << "Loading file: " << input_path << " ... ";
        test_data = read_image(input_path);
        std::cout << "Success (" << test_data.size() << " bytes)" << std::endl;
    } catch (...) {
        // Если файл не найден, генерируем случайные данные (1 МБ)
        std::cout << "File not found. Generating 1MB random data..." << std::endl;
        test_data.resize(1024 * 1024);
        for(size_t i=0; i<test_data.size(); ++i) test_data[i] = rand() % 256;
    }

    std::cout << "\nStarting benchmark on " << test_data.size() << " bytes..." << std::endl << std::endl;

    // Список режимов для тестирования
    std::vector<CipherMode> modes = {
        CipherMode::ECB,
        CipherMode::CBC,
        CipherMode::PCBC,
        CipherMode::CFB,
        CipherMode::OFB,
        CipherMode::CTR,
        CipherMode::RANDOM_DELTA
    };

    std::vector<BenchmarkResult> results;

    // Основной цикл тестирования
    for (const auto& mode : modes) {
        CipherContext ctx(cipher, key, mode, PaddingMode::PKCS7, iv);
        std::vector<uint8_t> encrypted;
        std::vector<uint8_t> decrypted;

        // Замер шифрования
        auto start_enc = std::chrono::high_resolution_clock::now();
        ctx.encrypt(test_data, encrypted);
        auto end_enc = std::chrono::high_resolution_clock::now();

        // Замер дешифрования
        auto start_dec = std::chrono::high_resolution_clock::now();
        ctx.decrypt(encrypted, decrypted);
        auto end_dec = std::chrono::high_resolution_clock::now();

        // Расчет времени
        std::chrono::duration<double, std::milli> enc_ms = end_enc - start_enc;
        std::chrono::duration<double, std::milli> dec_ms = end_dec - start_dec;

        // Проверка целостности
        bool status = (test_data == decrypted);

        // Сохранение примера результата (только для последнего файла)
        if (status && mode == CipherMode::CBC) {
            try {
                std::string output_path = "../tests/output/benchmark_test_cbc.pdf";
                save_image(output_path, decrypted);
            } catch(...) {}
        }

        results.push_back({get_mode_name(mode), enc_ms.count(), dec_ms.count(), status});
    }

    // Вывод таблицы
    const int w_mode = 15;
    const int w_time = 18;
    const int w_status = 10;
    const std::string line_sep = std::string(w_mode + w_time * 2 + w_status + 5, '-');

    std::cout << line_sep << std::endl;
    std::cout << "| " << std::left << std::setw(w_mode) << "Mode"
              << "| " << std::right << std::setw(w_time) << "Encrypt Time (ms)"
              << "| " << std::right << std::setw(w_time) << "Decrypt Time (ms)"
              << "| " << std::right << std::setw(w_status) << "Status" << " |" << std::endl;
    std::cout << line_sep << std::endl;

    for (const auto& res : results) {
        std::cout << "| " << std::left << std::setw(w_mode) << res.mode_name
                  << "| " << std::right << std::setw(w_time) << std::fixed << std::setprecision(2) << res.encrypt_time_ms
                  << "| " << std::right << std::setw(w_time) << std::fixed << std::setprecision(2) << res.decrypt_time_ms
                  << "| " << std::right << std::setw(w_status) << (res.status ? "OK" : "FAIL") << " |" << std::endl;
    }
    std::cout << line_sep << std::endl;

    // Анализ скорости (байтов в секунду для последнего режима)
    if (!results.empty()) {
        double total_time_sec = (results.back().encrypt_time_ms) / 1000.0;
        double speed_mbps = (test_data.size() / (1024.0 * 1024.0)) / total_time_sec;
        
        std::cout << "\nAnalysis:" << std::endl;
        std::cout << "Last run (" << results.back().mode_name << ") Speed: " 
                  << std::fixed << std::setprecision(2) << speed_mbps << " MB/s" << std::endl;
    }

    return 0;
}
