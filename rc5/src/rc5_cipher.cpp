#include "rc5_cipher.h"
#include <stdexcept>
#include <cstring>

RC5Cipher::RC5Cipher() {
    S_.resize(2 * (ROUNDS + 1));
}

uint32_t RC5Cipher::rotl(uint32_t value, uint32_t shift) const {
    shift &= 31;  // Модуль 32
    return (value << shift) | (value >> (32 - shift));
}

uint32_t RC5Cipher::rotr(uint32_t value, uint32_t shift) const {
    shift &= 31;  // Модуль 32
    return (value >> shift) | (value << (32 - shift));
}

void RC5Cipher::bytes_to_words(const std::vector<uint8_t>& bytes, uint32_t& A, uint32_t& B) const {
    A = static_cast<uint32_t>(bytes[0]) |
        (static_cast<uint32_t>(bytes[1]) << 8) |
        (static_cast<uint32_t>(bytes[2]) << 16) |
        (static_cast<uint32_t>(bytes[3]) << 24);
    
    B = static_cast<uint32_t>(bytes[4]) |
        (static_cast<uint32_t>(bytes[5]) << 8) |
        (static_cast<uint32_t>(bytes[6]) << 16) |
        (static_cast<uint32_t>(bytes[7]) << 24);
}

void RC5Cipher::words_to_bytes(uint32_t A, uint32_t B, std::vector<uint8_t>& bytes) const {
    bytes.resize(8);
    bytes[0] = static_cast<uint8_t>(A & 0xFF);
    bytes[1] = static_cast<uint8_t>((A >> 8) & 0xFF);
    bytes[2] = static_cast<uint8_t>((A >> 16) & 0xFF);
    bytes[3] = static_cast<uint8_t>((A >> 24) & 0xFF);
    
    bytes[4] = static_cast<uint8_t>(B & 0xFF);
    bytes[5] = static_cast<uint8_t>((B >> 8) & 0xFF);
    bytes[6] = static_cast<uint8_t>((B >> 16) & 0xFF);
    bytes[7] = static_cast<uint8_t>((B >> 24) & 0xFF);
}

void RC5Cipher::setup_key(const std::vector<uint8_t>& key) {
    if (key.size() != KEY_SIZE) {
        throw std::invalid_argument("RC5 key must be 16 bytes");
    }
    
    // Конвертируем ключ в массив слов
    int c = KEY_SIZE / 4;  // Количество 32-битных слов в ключе
    std::vector<uint32_t> L(c, 0);
    
    for (int i = 0; i < KEY_SIZE; i++) {
        L[i / 4] = (L[i / 4] << 8) | key[KEY_SIZE - 1 - i];
    }
    
    // Инициализация массива S
    S_[0] = P32;
    for (int i = 1; i < 2 * (ROUNDS + 1); i++) {
        S_[i] = S_[i - 1] + Q32;
    }
    
    // Смешивание секретного ключа
    uint32_t A = 0, B = 0;
    int i = 0, j = 0;
    int t = 2 * (ROUNDS + 1);
    int v = 3 * std::max(t, c);
    
    for (int s = 0; s < v; s++) {
        A = S_[i] = rotl(S_[i] + A + B, 3);
        B = L[j] = rotl(L[j] + A + B, (A + B) & 31);
        i = (i + 1) % t;
        j = (j + 1) % c;
    }
}

void RC5Cipher::set_encryption_key(const std::vector<uint8_t>& key) {
    key_ = key;
    setup_key(key);
}

void RC5Cipher::set_decryption_key(const std::vector<uint8_t>& key) {
    // Для RC5 ключ расширения одинаковый для шифрования и расшифрования
    set_encryption_key(key);
}

std::vector<uint8_t> RC5Cipher::encrypt_block(const std::vector<uint8_t>& plaintext) {
    if (plaintext.size() != BLOCK_SIZE) {
        throw std::invalid_argument("RC5 block must be 8 bytes");
    }
    
    uint32_t A, B;
    bytes_to_words(plaintext, A, B);
    
    A = A + S_[0];
    B = B + S_[1];
    
    for (int i = 1; i <= ROUNDS; i++) {
        A = rotl(A ^ B, B & 31) + S_[2 * i];
        B = rotl(B ^ A, A & 31) + S_[2 * i + 1];
    }
    
    std::vector<uint8_t> ciphertext;
    words_to_bytes(A, B, ciphertext);
    return ciphertext;
}

std::vector<uint8_t> RC5Cipher::decrypt_block(const std::vector<uint8_t>& ciphertext) {
    if (ciphertext.size() != BLOCK_SIZE) {
        throw std::invalid_argument("RC5 block must be 8 bytes");
    }
    
    uint32_t A, B;
    bytes_to_words(ciphertext, A, B);
    
    for (int i = ROUNDS; i >= 1; i--) {
        B = rotr(B - S_[2 * i + 1], A & 31) ^ A;
        A = rotr(A - S_[2 * i], B & 31) ^ B;
    }
    
    B = B - S_[1];
    A = A - S_[0];
    
    std::vector<uint8_t> plaintext;
    words_to_bytes(A, B, plaintext);
    return plaintext;
}

int RC5Cipher::get_block_size() const {
    return BLOCK_SIZE;
}

int RC5Cipher::get_key_size() const {
    return KEY_SIZE;
}
