#ifndef TRIPLE_DES_CIPHER_H
#define TRIPLE_DES_CIPHER_H

#include "interfaces.h"
#include "des_cipher.h"
#include <vector>
#include <memory>
#include <cstdint>

class TripleDESCipher : public IBlockCipher {
private:
    std::shared_ptr<DESCipher> des1_;
    std::shared_ptr<DESCipher> des2_;
    std::shared_ptr<DESCipher> des3_;
    std::vector<uint8_t> key_;

    enum class KeyingOption {
        THREE_KEYS,  
        TWO_KEYS     
    };

    KeyingOption keying_option_;

public:
    TripleDESCipher();

    void set_encryption_key(const std::vector<uint8_t>& key) override;
    void set_decryption_key(const std::vector<uint8_t>& key) override;
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& plaintext) override;
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& ciphertext) override;
    
    int get_block_size() const override;
    int get_key_size() const override;
};

#endif 
