#include "des_key_schedule.h"
#include <stdexcept>

void DESKeySchedule::left_shift(std::vector<uint8_t>& half, int shifts) {
    for (int s = 0; s < shifts; ++s) {
        bool first_bit = get_bit(half, 0);
        for (int i = 0; i < 27; ++i) {
            bool next = get_bit(half, i + 1);
            set_bit(half, i, next);
        }
        set_bit(half, 27, first_bit);
    }
}

std::vector<std::vector<uint8_t>> DESKeySchedule::generate_round_keys(
    const std::vector<uint8_t>& master_key
) {
    if (master_key.size() != MASTER_KEY_SIZE) {
        throw std::invalid_argument("DES key must be 8 bytes");
    }
    
    std::vector<int> pc1_vec(PC1, PC1 + 56);
    auto key56 = permute_bits(master_key, pc1_vec, 1);
    
    std::vector<uint8_t> c((28 + 7) / 8, 0), d((28 + 7) / 8, 0);
    for (int i = 0; i < 28; ++i) {
        set_bit(c, i, get_bit(key56, i));
        set_bit(d, i, get_bit(key56, i + 28));
    }
    
    std::vector<std::vector<uint8_t>> round_keys;
    
    for (int round = 0; round < ROUNDS; ++round) {
        left_shift(c, SHIFTS[round]);
        left_shift(d, SHIFTS[round]);
        
        std::vector<uint8_t> cd((56 + 7) / 8, 0);
        for (int i = 0; i < 28; ++i) {
            set_bit(cd, i, get_bit(c, i));
            set_bit(cd, i + 28, get_bit(d, i));
        }
        
        std::vector<int> pc2_vec(PC2, PC2 + 48);
        auto round_key = permute_bits(cd, pc2_vec, 1);
        round_keys.push_back(round_key);
    }
    
    return round_keys;
}

int DESKeySchedule::get_rounds_count() const { return ROUNDS; }
int DESKeySchedule::get_round_key_size() const { return ROUND_KEY_SIZE; }
int DESKeySchedule::get_master_key_size() const { return MASTER_KEY_SIZE; }
