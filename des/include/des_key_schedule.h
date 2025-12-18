#ifndef DES_KEY_SCHEDULE_H
#define DES_KEY_SCHEDULE_H

#include "interfaces.h"
#include "bit_utils.h"
#include <vector>
#include <cstdint>

class DESKeySchedule : public IKeySchedule {
private:
    static const int ROUNDS = 16;
    static const int MASTER_KEY_SIZE = 8;
    static const int ROUND_KEY_SIZE = 6;
    
    static constexpr int PC1[56] = {
        57, 49, 41, 33, 25, 17,  9,
         1, 58, 50, 42, 34, 26, 18,
        10,  2, 59, 51, 43, 35, 27,
        19, 11,  3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
         7, 62, 54, 46, 38, 30, 22,
        14,  6, 61, 53, 45, 37, 29,
        21, 13,  5, 28, 20, 12,  4
    };
    
    static constexpr int PC2[48] = {
        14, 17, 11, 24,  1,  5,
         3, 28, 15,  6, 21, 10,
        23, 19, 12,  4, 26,  8,
        16,  7, 27, 20, 13,  2,
        41, 52, 31, 37, 47, 55,
        30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53,
        46, 42, 50, 36, 29, 32
    };
    
    static constexpr int SHIFTS[16] = {
        1, 1, 2, 2, 2, 2, 2, 2,
        1, 2, 2, 2, 2, 2, 2, 1
    };
    
    void left_shift(std::vector<uint8_t>& half, int shifts);

public:
    std::vector<std::vector<uint8_t>> generate_round_keys(
        const std::vector<uint8_t>& master_key
    ) override;
    
    int get_rounds_count() const override;
    int get_round_key_size() const override;
    int get_master_key_size() const override;
};


#endif 
