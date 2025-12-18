#ifndef DEAL_KEY_SCHEDULE_H
#define DEAL_KEY_SCHEDULE_H

#include "interfaces.h"
#include "des_cipher.h"
#include <vector>
#include <cstdint>
#include <memory>

class DEALKeySchedule : public IKeySchedule {
private:
    int rounds;
    int key_size; // in bytes: 16, 24, or 32
    static constexpr int ROUND_KEY_SIZE = 8; // DES uses 8 bytes (48 bits)
    
public:
    explicit DEALKeySchedule(int key_size_bytes);
    
    std::vector<std::vector<uint8_t>> generate_round_keys(const std::vector<uint8_t>& master_key) override;
    int get_rounds_count() const override;
    int get_round_key_size() const override;
    int get_master_key_size() const override;
};

#endif 
