#ifndef BIT_UTILS_H
#define BIT_UTILS_H

#include <vector>
#include <cstdint>


bool get_bit(const std::vector<uint8_t>& data, int index);


void set_bit(std::vector<uint8_t>& data, int index, bool value);


std::vector<uint8_t> permute_bits(
    const std::vector<uint8_t>& input,
    const std::vector<int>& pblock,
    int start_index = 1
);

#endif 
