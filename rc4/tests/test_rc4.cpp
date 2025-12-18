#include "rc4.h"
#include <iostream>
#include <iomanip>
#include <cassert>
#include <fstream>
#include <chrono>

void printHex(const std::vector<uint8_t>& data, const std::string& label) {
    std::cout << label << ": ";
    for (size_t i = 0; i < std::min(data.size(), size_t(32)); i++) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]) << " ";
    }
    if (data.size() > 32) {
        std::cout << "... (" << std::dec << data.size() << " bytes total)";
    }
    std::cout << std::dec << std::endl;
}

void testBasicEncryption() {
    std::cout << "=== Test 1: Basic Encryption/Decryption ===" << std::endl;
    
    std::string key = "SecretKey123";
    std::string plaintext = "Hello, this is a test message for RC4 encryption!";
    
    RC4 cipher(key);
    
    std::cout << "Key: " << key << std::endl;
    std::cout << "Plaintext: " << plaintext << std::endl;
    
    auto encrypted = cipher.encrypt(plaintext);
    printHex(encrypted, "Encrypted");
    
    auto decrypted = cipher.decryptToString(encrypted);
    std::cout << "Decrypted: " << decrypted << std::endl;
    
    assert(plaintext == decrypted);
    std::cout << "✓ Encryption/Decryption successful!" << std::endl;
}

void testVectorEncryption() {
    std::cout << "\n=== Test 2: Vector-based Encryption ===" << std::endl;
    
    std::vector<uint8_t> key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    std::vector<uint8_t> data = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                  0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    
    RC4 cipher(key);
    
    printHex(key, "Key");
    printHex(data, "Original");
    
    auto encrypted = cipher.encrypt(data);
    printHex(encrypted, "Encrypted");
    
    auto decrypted = cipher.decrypt(encrypted);
    printHex(decrypted, "Decrypted");
    
    assert(data == decrypted);
    std::cout << "✓ Vector encryption successful!" << std::endl;
}

void testFileEncryption() {
    std::cout << "\n=== Test 3: File Encryption/Decryption ===" << std::endl;
    
    std::string testFile = "../tests/test_input.txt";
    std::string encryptedFile = "../tests/test_encrypted.bin";
    std::string decryptedFile = "../tests/test_decrypted.txt";
    
    // Считываем содержимое существующего файла
    std::ifstream inFile(testFile);
    if (!inFile) {
        std::cerr << "Error: Cannot open file " << testFile << std::endl;
        std::cerr << "Please create the file first!" << std::endl;
        return;
    }
    
    std::string content((std::istreambuf_iterator<char>(inFile)),
                        std::istreambuf_iterator<char>());
    inFile.close();
    
    std::cout << "Read test file: " << testFile << std::endl;
    std::cout << "Original content length: " << content.length() << " bytes" << std::endl;
    
    // Шифруем файл
    RC4 cipher("FileEncryptionKey2024");
    
    auto start = std::chrono::high_resolution_clock::now();
    bool encryptSuccess = cipher.encryptFile(testFile, encryptedFile);
    auto end = std::chrono::high_resolution_clock::now();
    auto encryptTime = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
    
    assert(encryptSuccess);
    std::cout << "✓ File encrypted successfully in " << encryptTime.count() << " μs" << std::endl;
    
    // Дешифруем файл
    start = std::chrono::high_resolution_clock::now();
    bool decryptSuccess = cipher.decryptFile(encryptedFile, decryptedFile);
    end = std::chrono::high_resolution_clock::now();
    auto decryptTime = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
    
    assert(decryptSuccess);
    std::cout << "✓ File decrypted successfully in " << decryptTime.count() << " μs" << std::endl;
    
    // Проверяем содержимое
    std::ifstream in(decryptedFile);
    std::string decryptedContent((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
    
    assert(content == decryptedContent);
    std::cout << "✓ Decrypted content matches original!" << std::endl;
}


void testAsyncFileEncryption() {
    std::cout << "\n=== Test 4: Async File Encryption ===" << std::endl;
    
    std::string testFile = "../tests/test_async_input.txt";
    std::string encryptedFile = "../tests/test_async_encrypted.bin";
    std::string decryptedFile = "../tests/test_async_decrypted.txt";
    
    // Считываем содержимое существующего файла
    std::ifstream inFile(testFile);
    if (!inFile) {
        std::cerr << "Error: Cannot open file " << testFile << std::endl;
        std::cerr << "Please create the file first!" << std::endl;
        return;
    }
    
    std::string content((std::istreambuf_iterator<char>(inFile)),
                        std::istreambuf_iterator<char>());
    inFile.close();
    
    std::cout << "Read test file: " << content.length() << " bytes" << std::endl;
    
    RC4 cipher("AsyncKey2024");
    
    // Асинхронное шифрование
    auto start = std::chrono::high_resolution_clock::now();
    auto encryptFuture = cipher.encryptFileAsync(testFile, encryptedFile);
    std::cout << "Encryption started asynchronously..." << std::endl;
    
    bool encryptSuccess = encryptFuture.get();
    auto end = std::chrono::high_resolution_clock::now();
    auto encryptTime = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    
    assert(encryptSuccess);
    std::cout << "✓ Async encryption completed in " << encryptTime.count() << " ms" << std::endl;
    
    // Асинхронное дешифрование
    start = std::chrono::high_resolution_clock::now();
    auto decryptFuture = cipher.decryptFileAsync(encryptedFile, decryptedFile);
    std::cout << "Decryption started asynchronously..." << std::endl;
    
    bool decryptSuccess = decryptFuture.get();
    end = std::chrono::high_resolution_clock::now();
    auto decryptTime = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    
    assert(decryptSuccess);
    std::cout << "✓ Async decryption completed in " << decryptTime.count() << " ms" << std::endl;
    
    // Проверка
    std::ifstream in(decryptedFile);
    std::string decryptedContent((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
    
    assert(content == decryptedContent);
    std::cout << "✓ Content verified!" << std::endl;
}

void testMultipleKeys() {
    std::cout << "\n=== Test 5: Multiple Keys ===" << std::endl;
    
    std::string plaintext = "Test message for multiple keys";
    std::vector<std::string> keys = {"Key1", "AnotherKey", "VerySecretKey123"};
    
    for (const auto& key : keys) {
        RC4 cipher(key);
        auto encrypted = cipher.encrypt(plaintext);
        auto decrypted = cipher.decryptToString(encrypted);
        
        std::cout << "Key: " << key << std::endl;
        printHex(encrypted, "  Encrypted");
        
        assert(plaintext == decrypted);
        std::cout << "  ✓ Success" << std::endl;
    }
}

int main() {
    try {
        std::cout << "RC4 Algorithm Implementation Test" << std::endl;
        std::cout << "==================================" << std::endl;
        
        testBasicEncryption();
        testVectorEncryption();
        testFileEncryption();
        testAsyncFileEncryption();
        testMultipleKeys();
        
        std::cout << "\n==================================" << std::endl;
        std::cout << "All tests passed successfully!" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}
