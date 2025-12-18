#ifndef DEAL_CIPHER_H
#define DEAL_CIPHER_H

#include "interfaces.h"
#include "feistel_network.h"
#include "deal_key_schedule.h"
#include "deal_round_function.h"
#include <vector>
#include <cstdint>
#include <memory>

class DEALCipher : public IBlockCipher {
private:
    std::shared_ptr<FeistelNetwork> feistel;
    std::vector<uint8_t> key;
    int key_size; // in bytes: 16, 24, or 32
    static constexpr int BLOCK_SIZE = 16; // 128 bits
    
public:
    explicit DEALCipher(int key_size_bytes = 16); // Default to 128-bit key
    
    void set_encryption_key(const std::vector<uint8_t>& key) override;
    void set_decryption_key(const std::vector<uint8_t>& key) override;
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& plaintext) override;
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& ciphertext) override;
    
    int get_block_size() const override;
    int get_key_size() const override;
};

#endif 
