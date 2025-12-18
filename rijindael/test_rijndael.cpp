#include "cipher_context.h"
#include "rijndael_cipher.h"
#include "image_utils.h"
#include <iostream>
#include <iomanip>
#include <memory>
#include <vector>
#include <string>
#include <filesystem>
#include <map>

struct BenchmarkResult {
    std::string mode;
    std::string padding;
    int keySize;
    int blockSize;
    std::string modulus;
    size_t originalSize;
    size_t encryptedSize;
    bool success;
};


void printTable(const std::vector<BenchmarkResult>& results) {
    std::cout << "\n╔════════════════════════════════════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                                      RIJNDAEL IMAGE ENCRYPTION BENCHMARK                   ║\n";
    std::cout << "╠══════════════╦══════════╦═══════╦═══════╦══════════╦══════════════╦══════════════╦═════════╣\n";
    std::cout << "║     Mode     ║ Padding  ║  Key  ║ Block ║ Modulus  ║   Original   ║  Encrypted   ║ Status  ║\n";
    std::cout << "║              ║          ║  Size ║  Size ║          ║  Size (B)    ║  Size (B)    ║         ║\n";
    std::cout << "╠══════════════╬══════════╬═══════╬═══════╬══════════╬══════════════╬══════════════╬═════════╣\n";
    
    for (const auto& result : results) {
        std::cout << "║ " << std::left << std::setw(13) << result.mode;
        std::cout << "║ " << std::left << std::setw(9) << result.padding;
        std::cout << "║ " << std::right << std::setw(6) << result.keySize;
        std::cout << "║ " << std::right << std::setw(6) << result.blockSize;
        std::cout << "║ " << std::left << std::setw(9) << result.modulus;
        std::cout << "║ " << std::right << std::setw(13) << result.originalSize;
        std::cout << "║ " << std::right << std::setw(13) << result.encryptedSize;
        std::cout << "║ " << (result.success ? "   ✓    " : "   ✗    ") << "║\n";
    }
    
    std::cout << "╚══════════════╩══════════╩═══════╩═══════╩══════════╩══════════════╩══════════════╩═════════╝\n";
    std::cout << "\nNotes:\n";
    std::cout << "  • ECB  = Electronic Codebook Mode\n";
    std::cout << "  • CBC  = Cipher Block Chaining Mode\n";
    std::cout << "  • PCBC = Propagating Cipher Block Chaining Mode\n";
    std::cout << "  • CFB  = Cipher Feedback Mode\n";
    std::cout << "  • OFB  = Output Feedback Mode\n";
    std::cout << "  • CTR  = Counter Mode\n";
    std::cout << "  • RD   = Random Delta Mode\n";
    std::cout << "  • Modulus: 0x1B = x^8 + x^4 + x^3 + x + 1 (AES standard)\n";
    std::cout << std::endl;
}


std::string getModeString(CipherMode mode) {
    switch (mode) {
        case CipherMode::ECB: return "ECB";
        case CipherMode::CBC: return "CBC";
        case CipherMode::PCBC: return "PCBC";
        case CipherMode::CFB: return "CFB";
        case CipherMode::OFB: return "OFB";
        case CipherMode::CTR: return "CTR";
        case CipherMode::RANDOM_DELTA: return "RANDOM_DELTA";
        default: return "UNKNOWN";
    }
}


std::string getPaddingString(PaddingMode padding) {
    switch (padding) {
        case PaddingMode::ZEROS: return "ZEROS";
        case PaddingMode::PKCS7: return "PKCS7";
        case PaddingMode::ANSI_X923: return "ANSI";
        case PaddingMode::ISO_10126: return "ISO";
        default: return "UNKNOWN";
    }
}


BenchmarkResult benchmarkEncryption(
    const std::string& inputPath,
    const std::string& outputPath,
    CipherMode mode,
    PaddingMode padding,
    int keySize,
    int blockSize,
    uint8_t modulus
) {
    BenchmarkResult result;
    result.mode = getModeString(mode);
    result.padding = getPaddingString(padding);
    result.keySize = keySize;
    result.blockSize = blockSize;
    
    char buf[10];
    sprintf(buf, "0x%02X", modulus);
    result.modulus = buf;
    result.success = false;
    
    try {
        std::vector<uint8_t> imageData = read_image(inputPath);
        result.originalSize = imageData.size();
        
        auto rijndael = std::make_shared<RijndaelCipher>(keySize, blockSize, modulus);
        
        std::vector<uint8_t> key(keySize / 8);
        for (size_t i = 0; i < key.size(); i++) {
            key[i] = static_cast<uint8_t>(rand() % 256);
        }
        
        std::vector<uint8_t> iv(blockSize / 8);
        for (size_t i = 0; i < iv.size(); i++) {
            iv[i] = static_cast<uint8_t>(rand() % 256);
        }
        
        CipherContext context(rijndael, key, mode, padding, iv);
        
        std::vector<uint8_t> encrypted;
        context.encrypt(imageData, encrypted);
        result.encryptedSize = encrypted.size();
        
        std::vector<uint8_t> decrypted;
        context.decrypt(encrypted, decrypted);
        
        result.success = (imageData == decrypted);
        
        if (result.success) {
            save_image(outputPath + "_decrypted" + std::filesystem::path(inputPath).extension().string(), decrypted);
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        result.success = false;
    }
    
    return result;
}


int main() {
    std::string inputPath = "../input/image.jpg";
    
    std::cout << "╔════════════════════════════════════════════════════════════════╗\n";
    std::cout << "║       RIJNDAEL IMAGE ENCRYPTION BENCHMARK TOOL                 ║\n";
    std::cout << "╚════════════════════════════════════════════════════════════════╝\n\n";
    std::cout << "Input image: " << inputPath << "\n";
    
    std::filesystem::create_directories("output");
    
    std::vector<BenchmarkResult> results;
    
    // Тестирование всех 7 режимов шифрования с разными настройками
    
    // ============ ECB Mode Tests ============
    std::cout << "[1/28] Testing ECB mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ecb_pkcs7_128", 
        CipherMode::ECB, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[2/28] Testing ECB mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ecb_zeros_192", 
        CipherMode::ECB, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[3/28] Testing ECB mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ecb_ansi_256", 
        CipherMode::ECB, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[4/28] Testing ECB mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ecb_iso_128", 
        CipherMode::ECB, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ CBC Mode Tests ============
    std::cout << "[5/28] Testing CBC mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cbc_pkcs7_128", 
        CipherMode::CBC, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[6/28] Testing CBC mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cbc_zeros_192", 
        CipherMode::CBC, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[7/28] Testing CBC mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cbc_ansi_256", 
        CipherMode::CBC, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[8/28] Testing CBC mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cbc_iso_128", 
        CipherMode::CBC, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ PCBC Mode Tests ============
    std::cout << "[9/28] Testing PCBC mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/pcbc_pkcs7_128", 
        CipherMode::PCBC, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[10/28] Testing PCBC mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/pcbc_zeros_192", 
        CipherMode::PCBC, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[11/28] Testing PCBC mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/pcbc_ansi_256", 
        CipherMode::PCBC, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[12/28] Testing PCBC mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/pcbc_iso_128", 
        CipherMode::PCBC, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ CFB Mode Tests ============
    std::cout << "[13/28] Testing CFB mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cfb_pkcs7_128", 
        CipherMode::CFB, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[14/28] Testing CFB mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cfb_zeros_192", 
        CipherMode::CFB, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[15/28] Testing CFB mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cfb_ansi_256", 
        CipherMode::CFB, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[16/28] Testing CFB mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/cfb_iso_128", 
        CipherMode::CFB, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ OFB Mode Tests ============
    std::cout << "[17/28] Testing OFB mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ofb_pkcs7_128", 
        CipherMode::OFB, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[18/28] Testing OFB mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ofb_zeros_192", 
        CipherMode::OFB, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[19/28] Testing OFB mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ofb_ansi_256", 
        CipherMode::OFB, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[20/28] Testing OFB mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ofb_iso_128", 
        CipherMode::OFB, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ CTR Mode Tests ============
    std::cout << "[21/28] Testing CTR mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ctr_pkcs7_128", 
        CipherMode::CTR, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[22/28] Testing CTR mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ctr_zeros_192", 
        CipherMode::CTR, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[23/28] Testing CTR mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ctr_ansi_256", 
        CipherMode::CTR, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[24/28] Testing CTR mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/ctr_iso_128", 
        CipherMode::CTR, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    // ============ RANDOM_DELTA Mode Tests ============
    std::cout << "[25/28] Testing RANDOM_DELTA mode with PKCS7 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/rd_pkcs7_128", 
        CipherMode::RANDOM_DELTA, PaddingMode::PKCS7, 128, 128, 0x1B
    ));
    
    std::cout << "[26/28] Testing RANDOM_DELTA mode with ZEROS padding (192/192)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/rd_zeros_192", 
        CipherMode::RANDOM_DELTA, PaddingMode::ZEROS, 192, 192, 0x1B
    ));
    
    std::cout << "[27/28] Testing RANDOM_DELTA mode with ANSI_X923 padding (256/256)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/rd_ansi_256", 
        CipherMode::RANDOM_DELTA, PaddingMode::ANSI_X923, 256, 256, 0x1B
    ));
    
    std::cout << "[28/28] Testing RANDOM_DELTA mode with ISO_10126 padding (128/128)..." << std::endl;
    results.push_back(benchmarkEncryption(
        inputPath, "../output/rd_iso_128", 
        CipherMode::RANDOM_DELTA, PaddingMode::ISO_10126, 128, 128, 0x1B
    ));
    
    printTable(results);
    
    // Статистика по режимам
    std::map<std::string, int> modeSuccessCount;
    std::map<std::string, int> modeTotalCount;
    
    for (const auto& r : results) {
        modeTotalCount[r.mode]++;
        if (r.success) {
            modeSuccessCount[r.mode]++;
        }
    }
    
    int totalSuccess = 0;
    for (const auto& r : results) {
        if (r.success) totalSuccess++;
    }
    
    std::cout << "\n╔════════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                      SUMMARY STATISTICS                        ║\n";
    std::cout << "╠════════════════════════════════════════════════════════════════╣\n";
    std::cout << "║ Total tests:                      " << std::setw(2) << results.size() << "                           ║\n";
    std::cout << "║ Successful tests:                 " << std::setw(2) << totalSuccess << "                           ║\n";
    std::cout << "║ Failed tests:                     " << std::setw(2) << (results.size() - totalSuccess) << "                           ║\n";
    std::cout << "╠════════════════════════════════════════════════════════════════╣\n";
    std::cout << "║                   SUCCESS RATE BY MODE                         ║\n";
    std::cout << "╠════════════════════════════════════════════════════════════════╣\n";
    
    for (const auto& [mode, total] : modeTotalCount) {
        int success = modeSuccessCount[mode];
        std::cout << "║ " << std::left << std::setw(13) << mode 
                  << ": " << std::right << std::setw(2) << success 
                  << "/" << std::setw(2) << total 
                  << " (" << std::setw(3) << (success * 100 / total) << "%)                                    ║\n";
    }
    
    std::cout << "╚════════════════════════════════════════════════════════════════╝\n";
    
    std::cout << "\nEncrypted files saved in: ./output/\n";
    std::cout << "Decrypted files saved in: ./output/\n";
    
    return 0;
}
