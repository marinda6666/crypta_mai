#include "bit_utils.h"
#include <stdexcept>


bool get_bit(const std::vector<uint8_t>& data, int index) {
    int byte_ind = index / 8;
    int bit_ind = 7 - (index % 8);
    return (data[byte_ind] >> bit_ind) & 1;
}


void set_bit(std::vector<uint8_t>& data, int index, bool value) {
    int byte_ind = index / 8;
    int bit_ind = 7 - (index % 8);
    if (value) {
        data[byte_ind] |= (1 << bit_ind);
    } else {
        data[byte_ind] &= ~(1 << bit_ind);
    }
}


std::vector<uint8_t> permute_bits(
    const std::vector<uint8_t>& input,
    const std::vector<int>& pblock,
    int start_index
) {
    int output_bits = pblock.size();
    std::vector<uint8_t> output((output_bits + 7) / 8, 0);
    
    for (size_t i = 0; i < pblock.size(); ++i) {
        int source_bit = pblock[i] - start_index;
        bool bit_val = get_bit(input, source_bit);
        set_bit(output, i, bit_val);
    }
    
    return output;
}