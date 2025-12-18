#ifndef RIJNDAEL_KEY_SCHEDULE_H
#define RIJNDAEL_KEY_SCHEDULE_H

#include "interfaces.h"
#include <vector>
#include <cstdint>

class RijndaelKeySchedule : public IKeySchedule {
public:
    RijndaelKeySchedule(int keySize, int blockSize, uint8_t modulus, const std::vector<uint8_t>& sbox);
    
    std::vector<std::vector<uint8_t>> generate_round_keys(const std::vector<uint8_t>& master_key) override;
    int get_rounds_count() const override { return Nr_; }
    int get_round_key_size() const override { return blockSize_ / 8; }
    int get_master_key_size() const override { return keySize_ / 8; }

private:
    int keySize_;
    int blockSize_;
    int Nk_;
    int Nb_;
    int Nr_;
    uint8_t modulus_;
    const std::vector<uint8_t>& sbox_;
    
    void subWord(std::vector<uint8_t>& word);
    void rotWord(std::vector<uint8_t>& word);
    uint8_t rcon(int round);
};

#endif // RIJNDAEL_KEY_SCHEDULE_H
