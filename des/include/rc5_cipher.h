#ifndef RC5_CIPHER_H
#define RC5_CIPHER_H

#include "interfaces.h"
#include <vector>
#include <cstdint>

class RC5Cipher : public IBlockCipher {
private:
    static const int WORD_SIZE = 32;  // w = 32 bits
    static const int ROUNDS = 12;     // r = 12 rounds
    static const int BLOCK_SIZE = 8;  // 2w/8 = 8 bytes
    static const int KEY_SIZE = 16;   // 16 bytes (128 bit)
    
    std::vector<uint32_t> S_;  // Expanded key table
    std::vector<uint8_t> key_;
    
    // Magic constants for w=32
    static constexpr uint32_t P32 = 0xB7E15163;
    static constexpr uint32_t Q32 = 0x9E3779B9;
    
    // Utility functions
    uint32_t rotl(uint32_t value, uint32_t shift) const;
    uint32_t rotr(uint32_t value, uint32_t shift) const;
    
    void bytes_to_words(const std::vector<uint8_t>& bytes, uint32_t& A, uint32_t& B) const;
    void words_to_bytes(uint32_t A, uint32_t B, std::vector<uint8_t>& bytes) const;
    
    void setup_key(const std::vector<uint8_t>& key);
    
public:
    RC5Cipher();
    
    void set_encryption_key(const std::vector<uint8_t>& key) override;
    void set_decryption_key(const std::vector<uint8_t>& key) override;
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& plaintext) override;
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& ciphertext) override;
    
    int get_block_size() const override;
    int get_key_size() const override;
};

#endif
