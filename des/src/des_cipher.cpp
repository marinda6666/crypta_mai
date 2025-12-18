#include "des_cipher.h"
#include "bit_utils.h"
#include <stdexcept>


DESCipher::DESCipher() {
    auto ks = std::make_shared<DESKeySchedule>();
    auto rf = std::make_shared<DESRoundFunction>();
    feistel_ = std::make_shared<FeistelNetwork>(ks, rf);
}

void DESCipher::set_encryption_key(const std::vector<uint8_t>& key) {
    if (key.size() != 8) {
        throw std::invalid_argument("DES key must be 8 bytes");
    }
    key_ = key;
    feistel_->set_key(key);
}

void DESCipher::set_decryption_key(const std::vector<uint8_t>& key) {
    set_encryption_key(key);
}

std::vector<uint8_t> DESCipher::encrypt_block(const std::vector<uint8_t>& plaintext) {
    if (plaintext.size() != 8) {
        throw std::invalid_argument("DES block must be 8 bytes");
    }
    
    std::vector<int> ip_vec(IP, IP + 64);
    auto after_ip = permute_bits(plaintext, ip_vec, 1);
    
    auto after_feistel = feistel_->encrypt_block(after_ip);
    
    std::vector<int> fp_vec(FP, FP + 64);
    auto ciphertext = permute_bits(after_feistel, fp_vec, 1);
    
    return ciphertext;
}

std::vector<uint8_t> DESCipher::decrypt_block(const std::vector<uint8_t>& ciphertext) {
    if (ciphertext.size() != 8) {
        throw std::invalid_argument("DES block must be 8 bytes");
    }
    
    std::vector<int> ip_vec(IP, IP + 64);
    auto after_ip = permute_bits(ciphertext, ip_vec, 1);
    
    auto after_feistel = feistel_->decrypt_block(after_ip);
    
    std::vector<int> fp_vec(FP, FP + 64);
    auto plaintext = permute_bits(after_feistel, fp_vec, 1);
    
    return plaintext;
}

int DESCipher::get_block_size() const { return 8; }
int DESCipher::get_key_size() const { return 8; }
