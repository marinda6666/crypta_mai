#ifndef DES_CIPHER_H
#define DES_CIPHER_H

#include "interfaces.h"
#include "feistel_network.h"
#include "des_key_schedule.h"
#include "des_round_function.h"
#include <vector>
#include <cstdint>
#include <memory>


class DESCipher : public IBlockCipher {
private:
    std::shared_ptr<FeistelNetwork> feistel_;
    std::vector<uint8_t> key_;
    
    static constexpr int IP[64] = {
        58, 50, 42, 34, 26, 18, 10,  2,
        60, 52, 44, 36, 28, 20, 12,  4,
        62, 54, 46, 38, 30, 22, 14,  6,
        64, 56, 48, 40, 32, 24, 16,  8,
        57, 49, 41, 33, 25, 17,  9,  1,
        59, 51, 43, 35, 27, 19, 11,  3,
        61, 53, 45, 37, 29, 21, 13,  5,
        63, 55, 47, 39, 31, 23, 15,  7
    };
    
    static constexpr int FP[64] = {
        40,  8, 48, 16, 56, 24, 64, 32,
        39,  7, 47, 15, 55, 23, 63, 31,
        38,  6, 46, 14, 54, 22, 62, 30,
        37,  5, 45, 13, 53, 21, 61, 29,
        36,  4, 44, 12, 52, 20, 60, 28,
        35,  3, 43, 11, 51, 19, 59, 27,
        34,  2, 42, 10, 50, 18, 58, 26,
        33,  1, 41,  9, 49, 17, 57, 25
    };

public:
    DESCipher();
    
    void set_encryption_key(const std::vector<uint8_t>& key) override;
    void set_decryption_key(const std::vector<uint8_t>& key) override;
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& plaintext) override;
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& ciphertext) override;
    
    int get_block_size() const override;
    int get_key_size() const override;
};

#endif 
