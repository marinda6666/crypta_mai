#include "rijndael_round_function.h"
#include "galois_field.h"

RijndaelRoundFunction::RijndaelRoundFunction(int blockSize, uint8_t modulus,
                                             const std::vector<uint8_t>& sbox,
                                             const std::vector<uint8_t>& invSbox)
    : blockSize_(blockSize), modulus_(modulus), sbox_(sbox), invSbox_(invSbox), isLastRound_(false) {
    Nb_ = blockSize / 32;
}

uint8_t RijndaelRoundFunction::gmul(uint8_t a, uint8_t b) {
    return GaloisField::multiply(a, b, modulus_);
}

void RijndaelRoundFunction::subBytes(std::vector<uint8_t>& state) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] = sbox_[state[i]];
    }
}

void RijndaelRoundFunction::invSubBytes(std::vector<uint8_t>& state) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] = invSbox_[state[i]];
    }
}

void RijndaelRoundFunction::shiftRows(std::vector<uint8_t>& state) {
    std::vector<uint8_t> temp(state.size());
    
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < Nb_; col++) {
            int shift = (row == 1) ? 1 : (row == 2) ? 2 : (row == 3) ? 3 : 0;
            if (Nb_ == 8 && row == 3) shift = 4;
            
            int newCol = (col + shift) % Nb_;
            temp[row + 4 * newCol] = state[row + 4 * col];
        }
    }
    state = temp;
}

void RijndaelRoundFunction::invShiftRows(std::vector<uint8_t>& state) {
    std::vector<uint8_t> temp(state.size());
    
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < Nb_; col++) {
            int shift = (row == 1) ? 1 : (row == 2) ? 2 : (row == 3) ? 3 : 0;
            if (Nb_ == 8 && row == 3) shift = 4;
            
            int newCol = (col - shift + Nb_) % Nb_;
            temp[row + 4 * newCol] = state[row + 4 * col];
        }
    }
    state = temp;
}

void RijndaelRoundFunction::mixColumns(std::vector<uint8_t>& state) {
    for (int col = 0; col < Nb_; col++) {
        uint8_t s0 = state[0 + 4 * col];
        uint8_t s1 = state[1 + 4 * col];
        uint8_t s2 = state[2 + 4 * col];
        uint8_t s3 = state[3 + 4 * col];
        
        state[0 + 4 * col] = gmul(0x02, s0) ^ gmul(0x03, s1) ^ s2 ^ s3;
        state[1 + 4 * col] = s0 ^ gmul(0x02, s1) ^ gmul(0x03, s2) ^ s3;
        state[2 + 4 * col] = s0 ^ s1 ^ gmul(0x02, s2) ^ gmul(0x03, s3);
        state[3 + 4 * col] = gmul(0x03, s0) ^ s1 ^ s2 ^ gmul(0x02, s3);
    }
}

void RijndaelRoundFunction::invMixColumns(std::vector<uint8_t>& state) {
    for (int col = 0; col < Nb_; col++) {
        uint8_t s0 = state[0 + 4 * col];
        uint8_t s1 = state[1 + 4 * col];
        uint8_t s2 = state[2 + 4 * col];
        uint8_t s3 = state[3 + 4 * col];
        
        state[0 + 4 * col] = gmul(0x0e, s0) ^ gmul(0x0b, s1) ^ gmul(0x0d, s2) ^ gmul(0x09, s3);
        state[1 + 4 * col] = gmul(0x09, s0) ^ gmul(0x0e, s1) ^ gmul(0x0b, s2) ^ gmul(0x0d, s3);
        state[2 + 4 * col] = gmul(0x0d, s0) ^ gmul(0x09, s1) ^ gmul(0x0e, s2) ^ gmul(0x0b, s3);
        state[3 + 4 * col] = gmul(0x0b, s0) ^ gmul(0x0d, s1) ^ gmul(0x09, s2) ^ gmul(0x0e, s3);
    }
}

void RijndaelRoundFunction::addRoundKey(std::vector<uint8_t>& state, const std::vector<uint8_t>& roundKey) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] ^= roundKey[i];
    }
}

std::vector<uint8_t> RijndaelRoundFunction::transform(const std::vector<uint8_t>& input_block,
                                                      const std::vector<uint8_t>& round_key) {
    std::vector<uint8_t> state = input_block;
    
    subBytes(state);
    shiftRows(state);
    
    if (!isLastRound_) {
        mixColumns(state);
    }
    
    addRoundKey(state, round_key);
    return state;
}
