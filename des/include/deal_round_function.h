#ifndef DEAL_ROUND_FUNCTION_H
#define DEAL_ROUND_FUNCTION_H

#include "interfaces.h"
#include "des_cipher.h"
#include <vector>
#include <cstdint>
#include <memory>

class DEALRoundFunction : public IRoundFunction {
private:
    std::shared_ptr<DESCipher> des_cipher;
    static constexpr int HALF_BLOCK_SIZE = 8;  
    static constexpr int REQUIRED_KEY_SIZE = 8; 
    
public:
    DEALRoundFunction();
    
    std::vector<uint8_t> transform(const std::vector<uint8_t>& half_block, 
                                   const std::vector<uint8_t>& round_key) override;
    int get_block_size() const override;
    int get_required_key_size() const override;
};

#endif 
