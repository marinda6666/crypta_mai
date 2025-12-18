#include "rijndael_cipher.h"
#include "galois_field.h"
#include <stdexcept>

RijndaelCipher::RijndaelCipher(int keySize, int blockSize, uint8_t modulus)
    : keySize_(keySize), blockSize_(blockSize), modulus_(modulus) {
    
    if (keySize != 128 && keySize != 192 && keySize != 256) {
        throw std::invalid_argument("Key size must be 128, 192, or 256 bits");
    }
    if (blockSize != 128 && blockSize != 192 && blockSize != 256) {
        throw std::invalid_argument("Block size must be 128, 192, or 256 bits");
    }
    
    int Nk = keySize / 32;
    Nb_ = blockSize / 32;
    Nr_ = (Nk > Nb_ ? Nk : Nb_) + 6;
    
    initializeSBoxes();
    
    keySchedule_ = std::make_unique<RijndaelKeySchedule>(keySize, blockSize, modulus, sbox_);
    roundFunction_ = std::make_unique<RijndaelRoundFunction>(blockSize, modulus, sbox_, invSbox_);
}

uint8_t RijndaelCipher::affineTransform(uint8_t byte) {
    uint8_t result = 0;
    uint8_t temp = byte;
    
    for (int i = 0; i < 8; i++) {
        uint8_t bit = 0;
        bit ^= (temp >> 0) & 1;
        bit ^= (temp >> 4) & 1;
        bit ^= (temp >> 5) & 1;
        bit ^= (temp >> 6) & 1;
        bit ^= (temp >> 7) & 1;
        bit ^= (0x63 >> i) & 1;
        
        result |= (bit << i);
        temp = (temp << 1) | (temp >> 7);
    }
    
    return result;
}

uint8_t RijndaelCipher::invAffineTransform(uint8_t byte) {
    uint8_t result = 0;
    uint8_t temp = byte;
    
    for (int i = 0; i < 8; i++) {
        uint8_t bit = 0;
        bit ^= (temp >> 2) & 1;
        bit ^= (temp >> 5) & 1;
        bit ^= (temp >> 7) & 1;
        bit ^= (0x05 >> i) & 1;
        
        result |= (bit << i);
        temp = (temp << 1) | (temp >> 7);
    }
    
    return result;
}

void RijndaelCipher::initializeSBoxes() {
    sbox_.resize(256);
    invSbox_.resize(256);
    
    sbox_[0] = affineTransform(0);
    for (int i = 1; i < 256; i++) {
        uint8_t inv = GaloisField::inverse(static_cast<uint8_t>(i), modulus_);
        sbox_[i] = affineTransform(inv);
    }
    
    for (int i = 0; i < 256; i++) {
        invSbox_[sbox_[i]] = static_cast<uint8_t>(i);
    }
}

void RijndaelCipher::addRoundKey(std::vector<uint8_t>& state, const std::vector<uint8_t>& roundKey) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] ^= roundKey[i];
    }
}

void RijndaelCipher::set_encryption_key(const std::vector<uint8_t>& key) {
    if (key.size() != static_cast<size_t>(keySize_ / 8)) {
        throw std::invalid_argument("Invalid key size");
    }
    encryptionRoundKeys_ = keySchedule_->generate_round_keys(key);
    decryptionRoundKeys_ = encryptionRoundKeys_;
}

void RijndaelCipher::set_decryption_key(const std::vector<uint8_t>& key) {
    set_encryption_key(key);
}

std::vector<uint8_t> RijndaelCipher::encrypt_block(const std::vector<uint8_t>& plaintext_block) {
    if (plaintext_block.size() != static_cast<size_t>(blockSize_ / 8)) {
        throw std::invalid_argument("Invalid block size");
    }
    if (encryptionRoundKeys_.empty()) {
        throw std::runtime_error("Encryption key not set");
    }
    
    std::vector<uint8_t> state = plaintext_block;
    
    addRoundKey(state, encryptionRoundKeys_[0]);
    
    for (int round = 1; round < Nr_; round++) {
        roundFunction_->setLastRound(false);
        state = roundFunction_->transform(state, encryptionRoundKeys_[round]);
    }
    
    roundFunction_->setLastRound(true);
    state = roundFunction_->transform(state, encryptionRoundKeys_[Nr_]);
    
    return state;
}

std::vector<uint8_t> RijndaelCipher::decrypt_block(const std::vector<uint8_t>& ciphertext_block) {
    if (ciphertext_block.size() != static_cast<size_t>(blockSize_ / 8)) {
        throw std::invalid_argument("Invalid block size");
    }
    if (decryptionRoundKeys_.empty()) {
        throw std::runtime_error("Decryption key not set");
    }
    
    std::vector<uint8_t> state = ciphertext_block;
    
    addRoundKey(state, decryptionRoundKeys_[Nr_]);
    
    roundFunction_->invShiftRows(state);
    roundFunction_->invSubBytes(state);
    
    for (int round = Nr_ - 1; round >= 1; round--) {
        addRoundKey(state, decryptionRoundKeys_[round]);
        roundFunction_->invMixColumns(state);
        roundFunction_->invShiftRows(state);
        roundFunction_->invSubBytes(state);
    }
    
    addRoundKey(state, decryptionRoundKeys_[0]);
    
    return state;
}
