#include "triple_des_cipher.h"
#include <stdexcept>
#include <cstring>

TripleDESCipher::TripleDESCipher() {
    des1_ = std::make_shared<DESCipher>();
    des2_ = std::make_shared<DESCipher>();
    des3_ = std::make_shared<DESCipher>();
    keying_option_ = KeyingOption::THREE_KEYS;
}

void TripleDESCipher::set_encryption_key(const std::vector<uint8_t>& key) {
    if (key.size() != 24 && key.size() != 16) {
        throw std::invalid_argument(
            "Triple DES key must be either 24 bytes (3 keys) or 16 bytes (2 keys)"
        );
    }

    key_ = key;

    std::vector<uint8_t> k1(8), k2(8), k3(8);

    if (key.size() == 24) {
        keying_option_ = KeyingOption::THREE_KEYS;
        std::copy(key.begin(), key.begin() + 8, k1.begin());
        std::copy(key.begin() + 8, key.begin() + 16, k2.begin());
        std::copy(key.begin() + 16, key.begin() + 24, k3.begin());
    } else {
        keying_option_ = KeyingOption::TWO_KEYS;
        std::copy(key.begin(), key.begin() + 8, k1.begin());
        std::copy(key.begin() + 8, key.begin() + 16, k2.begin());
        k3 = k1;  
    }

    des1_->set_encryption_key(k1);
    des2_->set_decryption_key(k2);  
    des3_->set_encryption_key(k3);
}

void TripleDESCipher::set_decryption_key(const std::vector<uint8_t>& key) {
    set_encryption_key(key);
}

std::vector<uint8_t> TripleDESCipher::encrypt_block(
    const std::vector<uint8_t>& plaintext
) {
    if (plaintext.size() != 8) {
        throw std::invalid_argument("Triple DES block must be 8 bytes");
    }

    auto temp1 = des1_->encrypt_block(plaintext);
    auto temp2 = des2_->decrypt_block(temp1);
    auto ciphertext = des3_->encrypt_block(temp2);

    return ciphertext;
}

std::vector<uint8_t> TripleDESCipher::decrypt_block(
    const std::vector<uint8_t>& ciphertext
) {
    if (ciphertext.size() != 8) {
        throw std::invalid_argument("Triple DES block must be 8 bytes");
    }

    auto temp1 = des3_->decrypt_block(ciphertext);
    auto temp2 = des2_->encrypt_block(temp1);
    auto plaintext = des1_->decrypt_block(temp2);

    return plaintext;
}

int TripleDESCipher::get_block_size() const {
    return 8;  
}

int TripleDESCipher::get_key_size() const {
    return keying_option_ == KeyingOption::THREE_KEYS ? 24 : 16;
}
