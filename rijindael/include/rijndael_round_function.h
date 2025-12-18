#ifndef RIJNDAEL_ROUND_FUNCTION_H
#define RIJNDAEL_ROUND_FUNCTION_H

#include "interfaces.h"
#include <vector>
#include <cstdint>

class RijndaelRoundFunction : public IRoundFunction {
public:
    RijndaelRoundFunction(int blockSize, uint8_t modulus, 
                          const std::vector<uint8_t>& sbox,
                          const std::vector<uint8_t>& invSbox);
    
    std::vector<uint8_t> transform(const std::vector<uint8_t>& input_block,
                                   const std::vector<uint8_t>& round_key) override;
    
    int get_block_size() const override { return blockSize_ / 8; }
    int get_required_key_size() const override { return blockSize_ / 8; }
    
    void setLastRound(bool isLast) { isLastRound_ = isLast; }
    
    // Публичные методы для использования в decrypt_block
    void subBytes(std::vector<uint8_t>& state);
    void invSubBytes(std::vector<uint8_t>& state);
    void shiftRows(std::vector<uint8_t>& state);
    void invShiftRows(std::vector<uint8_t>& state);
    void mixColumns(std::vector<uint8_t>& state);
    void invMixColumns(std::vector<uint8_t>& state);

private:
    int blockSize_;
    int Nb_;
    uint8_t modulus_;
    const std::vector<uint8_t>& sbox_;
    const std::vector<uint8_t>& invSbox_;
    bool isLastRound_;
    
    void addRoundKey(std::vector<uint8_t>& state, const std::vector<uint8_t>& roundKey);
    uint8_t gmul(uint8_t a, uint8_t b);
};

#endif // RIJNDAEL_ROUND_FUNCTION_H
