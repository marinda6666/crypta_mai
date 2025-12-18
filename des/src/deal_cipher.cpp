#include "deal_cipher.h"
#include <stdexcept>

DEALCipher::DEALCipher(int key_size_bytes) : key_size(key_size_bytes) {
    if (key_size != 16 && key_size != 24 && key_size != 32) {
        throw std::invalid_argument("DEAL key size must be 16, 24, or 32 bytes");
    }
    
    auto ks = std::make_shared<DEALKeySchedule>(key_size);
    auto rf = std::make_shared<DEALRoundFunction>();
    feistel = std::make_shared<FeistelNetwork>(ks, rf);
}

void DEALCipher::set_encryption_key(const std::vector<uint8_t>& key) {
    if (static_cast<int>(key.size()) != key_size) {
        throw std::invalid_argument("DEAL key must match configured size");
    }
    
    this->key = key;
    feistel->set_key(key);
}

void DEALCipher::set_decryption_key(const std::vector<uint8_t>& key) {
    set_encryption_key(key);
}

std::vector<uint8_t> DEALCipher::encrypt_block(const std::vector<uint8_t>& plaintext) {
    if (static_cast<int>(plaintext.size()) != BLOCK_SIZE) {
        throw std::invalid_argument("DEAL block must be 16 bytes");
    }
    
    return feistel->encrypt_block(plaintext);
}

std::vector<uint8_t> DEALCipher::decrypt_block(const std::vector<uint8_t>& ciphertext) {
    if (static_cast<int>(ciphertext.size()) != BLOCK_SIZE) {
        throw std::invalid_argument("DEAL block must be 16 bytes");
    }
    
    return feistel->decrypt_block(ciphertext);
}

int DEALCipher::get_block_size() const {
    return BLOCK_SIZE;
}

int DEALCipher::get_key_size() const {
    return key_size;
}
