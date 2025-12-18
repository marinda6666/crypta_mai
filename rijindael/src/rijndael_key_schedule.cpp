#include "rijndael_key_schedule.h"
#include "galois_field.h"

RijndaelKeySchedule::RijndaelKeySchedule(int keySize, int blockSize, uint8_t modulus, const std::vector<uint8_t>& sbox)
    : keySize_(keySize), blockSize_(blockSize), modulus_(modulus), sbox_(sbox) {
    
    Nk_ = keySize / 32;
    Nb_ = blockSize / 32;
    Nr_ = (Nk_ > Nb_ ? Nk_ : Nb_) + 6;
}

uint8_t RijndaelKeySchedule::rcon(int round) {
    uint8_t result = 1;
    for (int i = 1; i < round; i++) {
        result = GaloisField::multiply(result, 0x02, modulus_);
    }
    return result;
}

void RijndaelKeySchedule::subWord(std::vector<uint8_t>& word) {
    for (size_t i = 0; i < word.size(); i++) {
        word[i] = sbox_[word[i]];
    }
}

void RijndaelKeySchedule::rotWord(std::vector<uint8_t>& word) {
    uint8_t temp = word[0];
    for (size_t i = 0; i < word.size() - 1; i++) {
        word[i] = word[i + 1];
    }
    word[word.size() - 1] = temp;
}

std::vector<std::vector<uint8_t>> RijndaelKeySchedule::generate_round_keys(const std::vector<uint8_t>& master_key) {
    std::vector<std::vector<uint8_t>> roundKeys;
    int totalWords = Nb_ * (Nr_ + 1);
    
    std::vector<std::vector<uint8_t>> w(totalWords, std::vector<uint8_t>(4));
    
    for (int i = 0; i < Nk_; i++) {
        for (int j = 0; j < 4; j++) {
            w[i][j] = master_key[4 * i + j];
        }
    }
    
    for (int i = Nk_; i < totalWords; i++) {
        std::vector<uint8_t> temp = w[i - 1];
        
        if (i % Nk_ == 0) {
            rotWord(temp);
            subWord(temp);
            temp[0] ^= rcon(i / Nk_);
        } else if (Nk_ > 6 && i % Nk_ == 4) {
            subWord(temp);
        }
        
        for (int j = 0; j < 4; j++) {
            w[i][j] = w[i - Nk_][j] ^ temp[j];
        }
    }
    
    for (int round = 0; round <= Nr_; round++) {
        std::vector<uint8_t> roundKey;
        for (int col = 0; col < Nb_; col++) {
            for (int row = 0; row < 4; row++) {
                roundKey.push_back(w[round * Nb_ + col][row]);
            }
        }
        roundKeys.push_back(roundKey);
    }
    
    return roundKeys;
}
