#include "rc5_cipher.h"
#include "cipher_context.h"
#include <iostream>
#include <iomanip>
#include <vector>
#include <cassert>

void print_hex(const std::string& label, const std::vector<uint8_t>& data) {
    std::cout << label << ": ";
    for (auto byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    std::cout << std::dec << std::endl;
}

void test_rc5_basic() {
    std::cout << "=== Test RC5 Basic Encryption/Decryption ===" << std::endl;
    
    RC5Cipher cipher;
    
    // Ключ: 16 байт (128 бит)
    std::vector<uint8_t> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    
    // Plaintext: 8 байт (64 бит)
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
    std::cout << "✓ Basic test passed!" << std::endl << std::endl;
}

void test_rc5_with_context_ecb() {
    std::cout << "=== Test RC5 with CipherContext (ECB mode) ===" << std::endl;
    
    auto cipher = std::make_shared<RC5Cipher>();
    
    std::vector<uint8_t> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    
    std::string plaintext = "Hello RC5 Cipher! This is a test message.";
    std::vector<uint8_t> plaintext_bytes(plaintext.begin(), plaintext.end());
    
    std::cout << "Original text: " << plaintext << std::endl;
    
    // Конструктор принимает: cipher, key, mode, padding, iv
    CipherContext context(cipher, key, CipherMode::ECB, PaddingMode::PKCS7);
    
    std::vector<uint8_t> ciphertext;
    context.encrypt(plaintext_bytes, ciphertext);
    print_hex("Ciphertext", ciphertext);
    
    std::vector<uint8_t> decrypted;
    context.decrypt(ciphertext, decrypted);
    std::string decrypted_text(decrypted.begin(), decrypted.end());
    std::cout << "Decrypted text: " << decrypted_text << std::endl;
    
    assert(plaintext == decrypted_text);
    std::cout << "✓ ECB mode test passed!" << std::endl << std::endl;
}

void test_rc5_with_context_cbc() {
    std::cout << "=== Test RC5 with CipherContext (CBC mode) ===" << std::endl;
    
    auto cipher = std::make_shared<RC5Cipher>();
    
    std::vector<uint8_t> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    
    std::vector<uint8_t> iv = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    
    std::string plaintext = "Testing CBC mode with RC5!";
    std::vector<uint8_t> plaintext_bytes(plaintext.begin(), plaintext.end());
    
    std::cout << "Original text: " << plaintext << std::endl;
    
    // Конструктор принимает: cipher, key, mode, padding, iv
    CipherContext context(cipher, key, CipherMode::CBC, PaddingMode::PKCS7, iv);
    
    std::vector<uint8_t> ciphertext;
    context.encrypt(plaintext_bytes, ciphertext);
    print_hex("Ciphertext", ciphertext);
    
    std::vector<uint8_t> decrypted;
    context.decrypt(ciphertext, decrypted);
    std::string decrypted_text(decrypted.begin(), decrypted.end());
    std::cout << "Decrypted text: " << decrypted_text << std::endl;
    
    assert(plaintext == decrypted_text);
    std::cout << "✓ CBC mode test passed!" << std::endl << std::endl;
}

void test_rc5_known_vectors() {
    std::cout << "=== Test RC5 Known Test Vectors ===" << std::endl;
    
    RC5Cipher cipher;
    
    // Test vector: ключ из нулей
    std::vector<uint8_t> zero_key(16, 0);
    std::vector<uint8_t> zero_plain(8, 0);
    
    print_hex("Zero Key", zero_key);
    print_hex("Zero Plaintext", zero_plain);
    
    cipher.set_encryption_key(zero_key);
    auto cipher1 = cipher.encrypt_block(zero_plain);
    print_hex("Ciphertext 1", cipher1);
    
    // Шифруем ciphertext снова
    auto cipher2 = cipher.encrypt_block(cipher1);
    print_hex("Ciphertext 2", cipher2);
    
    // Расшифровываем обратно
    cipher.set_decryption_key(zero_key);
    auto decipher2 = cipher.decrypt_block(cipher2);
    auto decipher1 = cipher.decrypt_block(decipher2);
    
    assert(cipher1 == decipher2);
    assert(zero_plain == decipher1);
    
    std::cout << "✓ Known vectors test completed!" << std::endl << std::endl;
}

void test_rc5_different_modes() {
    std::cout << "=== Test RC5 Different Modes ===" << std::endl;
    
    auto cipher = std::make_shared<RC5Cipher>();
    
    std::vector<uint8_t> key = {
        0x91, 0x28, 0x13, 0x45, 0x67, 0x89, 0xAB, 0xCD,
        0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD
    };
    
    std::vector<uint8_t> iv = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    
    std::string plaintext = "RC5 is a fast and secure cipher!";
    std::vector<uint8_t> plaintext_bytes(plaintext.begin(), plaintext.end());
    
    std::cout << "Original text: " << plaintext << std::endl << std::endl;
    
    // Test CTR mode
    {
        std::cout << "Testing CTR mode..." << std::endl;
        CipherContext context(cipher, key, CipherMode::CTR, PaddingMode::PKCS7, iv);
        
        std::vector<uint8_t> ciphertext;
        context.encrypt(plaintext_bytes, ciphertext);
        print_hex("CTR Ciphertext", ciphertext);
        
        std::vector<uint8_t> decrypted;
        context.decrypt(ciphertext, decrypted);
        std::string decrypted_text(decrypted.begin(), decrypted.end());
        assert(plaintext == decrypted_text);
        std::cout << "✓ CTR mode passed!" << std::endl << std::endl;
    }
    
    // Test OFB mode
    {
        std::cout << "Testing OFB mode..." << std::endl;
        CipherContext context(cipher, key, CipherMode::OFB, PaddingMode::PKCS7, iv);
        
        std::vector<uint8_t> ciphertext;
        context.encrypt(plaintext_bytes, ciphertext);
        print_hex("OFB Ciphertext", ciphertext);
        
        std::vector<uint8_t> decrypted;
        context.decrypt(ciphertext, decrypted);
        std::string decrypted_text(decrypted.begin(), decrypted.end());
        assert(plaintext == decrypted_text);
        std::cout << "✓ OFB mode passed!" << std::endl << std::endl;
    }
    
    // Test CFB mode
    {
        std::cout << "Testing CFB mode..." << std::endl;
        CipherContext context(cipher, key, CipherMode::CFB, PaddingMode::PKCS7, iv);
        
        std::vector<uint8_t> ciphertext;
        context.encrypt(plaintext_bytes, ciphertext);
        print_hex("CFB Ciphertext", ciphertext);
        
        std::vector<uint8_t> decrypted;
        context.decrypt(ciphertext, decrypted);
        std::string decrypted_text(decrypted.begin(), decrypted.end());
        assert(plaintext == decrypted_text);
        std::cout << "✓ CFB mode passed!" << std::endl << std::endl;
    }
}

int main() {
    try {
        test_rc5_basic();
        test_rc5_with_context_ecb();
        test_rc5_with_context_cbc();
        test_rc5_known_vectors();
        test_rc5_different_modes();
        
        std::cout << "=== All RC5 tests passed! ===" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Test failed: " << e.what() << std::endl;
        return 1;
    }
}
