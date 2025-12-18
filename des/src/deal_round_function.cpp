#include "deal_round_function.h"
#include <stdexcept>

DEALRoundFunction::DEALRoundFunction() {
    des_cipher = std::make_shared<DESCipher>();
}

std::vector<uint8_t> DEALRoundFunction::transform(const std::vector<uint8_t>& half_block, 
                                                   const std::vector<uint8_t>& round_key) {
    if (static_cast<int>(half_block.size()) != HALF_BLOCK_SIZE) {
        throw std::invalid_argument("DEAL round function expects 64-bit (8 byte) half block");
    }
    
    if (static_cast<int>(round_key.size()) != REQUIRED_KEY_SIZE) {
        throw std::invalid_argument("DEAL round key must be 64 bits (8 bytes)");
    }
    
    // Use round key as DES key and encrypt the half block
    des_cipher->set_encryption_key(round_key);
    return des_cipher->encrypt_block(half_block);
}

int DEALRoundFunction::get_block_size() const {
    // Возвращаем размер ПОЛУБЛОКА (половины полного блока DEAL)
    // FeistelNetwork умножит это на 2 для получения полного размера
    return HALF_BLOCK_SIZE;
}

int DEALRoundFunction::get_required_key_size() const {
    return REQUIRED_KEY_SIZE;
}
