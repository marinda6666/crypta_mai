#include "deal_key_schedule.h"
#include <stdexcept>

DEALKeySchedule::DEALKeySchedule(int key_size_bytes) : key_size(key_size_bytes) {
    if (key_size == 16) {
        rounds = 6;  // 128-bit key
    } else if (key_size == 24) {
        rounds = 6;  // 192-bit key
    } else if (key_size == 32) {
        rounds = 8;  // 256-bit key
    } else {
        throw std::invalid_argument("DEAL key size must be 16, 24, or 32 bytes");
    }
}

std::vector<std::vector<uint8_t>> DEALKeySchedule::generate_round_keys(const std::vector<uint8_t>& master_key) {
    if (static_cast<int>(master_key.size()) != key_size) {
        throw std::invalid_argument("Invalid key size for DEAL");
    }
    
    std::vector<std::vector<uint8_t>> round_keys;
    
    DESCipher des_schedule;
    std::vector<uint8_t> schedule_key(8, 0x00); 
    des_schedule.set_encryption_key(schedule_key);
    
    int num_key_blocks = key_size / 8;
    std::vector<std::vector<uint8_t>> key_blocks;
    
    for (int i = 0; i < num_key_blocks; ++i) {
        std::vector<uint8_t> block(master_key.begin() + i * 8, master_key.begin() + (i + 1) * 8);
        key_blocks.push_back(block);
    }
    
    for (int r = 0; r < rounds; ++r) {
        int block_idx = r % num_key_blocks;
        std::vector<uint8_t> round_key = des_schedule.encrypt_block(key_blocks[block_idx]);
        round_keys.push_back(round_key);
        key_blocks[block_idx] = round_key;
    }
    
    return round_keys;
}

int DEALKeySchedule::get_rounds_count() const {
    return rounds;
}

int DEALKeySchedule::get_round_key_size() const {
    return ROUND_KEY_SIZE;
}

int DEALKeySchedule::get_master_key_size() const {
    return key_size;
}
