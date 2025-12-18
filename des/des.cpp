#include "des_cipher.h"
#include "cipher_context.h"
#include "image_utils.h"

#include <iostream>
#include <iomanip>
#include <vector>
#include <string>
#include <chrono>
#include <map>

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

int main() {
    std::cout << "=== DES Encryption Performance Benchmark ===" << std::endl << std::endl;

    // Подготовка данных
    auto cipher = std::make_shared<DESCipher>();
    std::vector<uint8_t> key = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    std::vector<uint8_t> iv = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
    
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
