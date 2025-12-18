#ifndef RIJNDAEL_CIPHER_H
#define RIJNDAEL_CIPHER_H

#include "interfaces.h"
#include "rijndael_key_schedule.h"
#include "rijndael_round_function.h"
#include <vector>
#include <cstdint>
#include <memory>

class RijndaelCipher : public IBlockCipher {
public:
    RijndaelCipher(int keySize, int blockSize, uint8_t modulus);
    
    void set_encryption_key(const std::vector<uint8_t>& key) override;
    void set_decryption_key(const std::vector<uint8_t>& key) override;
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& plaintext_block) override;
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& ciphertext_block) override;
    
    int get_block_size() const override { return blockSize_ / 8; }
    int get_key_size() const override { return keySize_ / 8; }

private:
    int keySize_;
    int blockSize_;
    int Nr_;
    int Nb_;
    uint8_t modulus_;
    
    std::vector<uint8_t> sbox_;
    std::vector<uint8_t> invSbox_;
    
    std::vector<std::vector<uint8_t>> encryptionRoundKeys_;
    std::vector<std::vector<uint8_t>> decryptionRoundKeys_;
    
    std::unique_ptr<RijndaelKeySchedule> keySchedule_;
    std::unique_ptr<RijndaelRoundFunction> roundFunction_;
    
    void initializeSBoxes();
    void addRoundKey(std::vector<uint8_t>& state, const std::vector<uint8_t>& roundKey);
    uint8_t affineTransform(uint8_t byte);
    uint8_t invAffineTransform(uint8_t byte);
};

#endif // RIJNDAEL_CIPHER_H
