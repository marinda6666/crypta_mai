#ifndef FEISTEL_NETWORK_H
#define FEISTEL_NETWORK_H

#include "interfaces.h"
#include <vector>
#include <cstdint>
#include <memory>

class FeistelNetwork {
private:
    std::shared_ptr<IKeySchedule> key_schedule_;
    std::shared_ptr<IRoundFunction> round_function_;
    std::vector<std::vector<uint8_t>> round_keys_;
    int rounds_;
    int block_size_;
    
    std::vector<uint8_t> xor_blocks(const std::vector<uint8_t>& a,
                                     const std::vector<uint8_t>& b);

public:
    FeistelNetwork(std::shared_ptr<IKeySchedule> key_schedule,
                   std::shared_ptr<IRoundFunction> round_function);
    
    void set_key(const std::vector<uint8_t>& master_key);
    
    std::vector<uint8_t> encrypt_block(const std::vector<uint8_t>& block);
    std::vector<uint8_t> decrypt_block(const std::vector<uint8_t>& block);
    
    int get_block_size() const;
};

#endif 
