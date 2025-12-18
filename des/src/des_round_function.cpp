#include "des_round_function.h"
#include <stdexcept>

std::vector<uint8_t> DESRoundFunction::xor_blocks(
    const std::vector<uint8_t>& a,
    const std::vector<uint8_t>& b
) {
    size_t size = std::min(a.size(), b.size());
    std::vector<uint8_t> result(size);
    for (size_t i = 0; i < size; ++i) {
        result[i] = a[i] ^ b[i];
    }
    return result;
}

std::vector<uint8_t> DESRoundFunction::substitute(const std::vector<uint8_t>& input48) {
    std::vector<uint8_t> output32((32 + 7) / 8, 0);
    
    for (int i = 0; i < 8; ++i) {
        int bit_start = i * 6;
        
        bool b1 = get_bit(input48, bit_start + 0);
        bool b6 = get_bit(input48, bit_start + 5);
        int row = (b1 ? 2 : 0) | (b6 ? 1 : 0);
        
        bool b2 = get_bit(input48, bit_start + 1);
        bool b3 = get_bit(input48, bit_start + 2);
        bool b4 = get_bit(input48, bit_start + 3);
        bool b5 = get_bit(input48, bit_start + 4);
        int col = (b2 ? 8 : 0) | (b3 ? 4 : 0) | (b4 ? 2 : 0) | (b5 ? 1 : 0);
        
        int val = S[i][row][col];
        
        int out_start = i * 4;
        set_bit(output32, out_start + 0, (val >> 3) & 1);
        set_bit(output32, out_start + 1, (val >> 2) & 1);
        set_bit(output32, out_start + 2, (val >> 1) & 1);
        set_bit(output32, out_start + 3, val & 1);
    }
    
    return output32;
}

std::vector<uint8_t> DESRoundFunction::transform(
    const std::vector<uint8_t>& input_block,
    const std::vector<uint8_t>& round_key
) {
    if (input_block.size() != BLOCK_SIZE) {
        throw std::invalid_argument("DES Round: input must be 4 bytes");
    }
    if (round_key.size() != ROUND_KEY_SIZE) {
        throw std::invalid_argument("DES Round: key must be 6 bytes");
    }
    
    std::vector<int> e_vec(E, E + 48);
    auto expanded = permute_bits(input_block, e_vec, 1);
    
    auto xored = xor_blocks(expanded, round_key);
    auto substituted = substitute(xored);
    
    std::vector<int> p_vec(P, P + 32);
    auto permuted = permute_bits(substituted, p_vec, 1);
    
    return permuted;
}

int DESRoundFunction::get_block_size() const { return BLOCK_SIZE; }
int DESRoundFunction::get_required_key_size() const { return ROUND_KEY_SIZE; }
