#ifndef INTERFACES_H
#define INTERFACES_H

#include <vector>
#include <cstdint>
#include <memory>


class IKeySchedule {
public:
    virtual ~IKeySchedule() = default;
    virtual std::vector<std::vector<uint8_t>> generate_round_keys(
        const std::vector<uint8_t>& master_key) = 0;
    virtual int get_rounds_count() const = 0;
    virtual int get_round_key_size() const = 0;
    virtual int get_master_key_size() const = 0;
};


class IRoundFunction {
public:
    virtual ~IRoundFunction() = default;
    virtual std::vector<uint8_t> transform(
        const std::vector<uint8_t>& input_block,
        const std::vector<uint8_t>& round_key) = 0;
    virtual int get_block_size() const = 0;
    virtual int get_required_key_size() const = 0;
};


class IBlockCipher {
public:
    virtual ~IBlockCipher() = default;
    virtual void set_encryption_key(const std::vector<uint8_t>& key) = 0;
    virtual void set_decryption_key(const std::vector<uint8_t>& key) = 0;
    virtual std::vector<uint8_t> encrypt_block(
        const std::vector<uint8_t>& plaintext_block) = 0;
    virtual std::vector<uint8_t> decrypt_block(
        const std::vector<uint8_t>& ciphertext_block) = 0;
    virtual int get_block_size() const = 0;
    virtual int get_key_size() const = 0;
};


enum class CipherMode {
    ECB,          // Electronic Codebook
    CBC,          // Cipher Block Chaining
    PCBC,         // Propagating Cipher Block Chaining
    CFB,          // Cipher Feedback
    OFB,          // Output Feedback
    CTR,          // Counter
    RANDOM_DELTA  // Random Delta
};


enum class PaddingMode {
    ZEROS,        // Дополнение нулями
    ANSI_X923,    // ANSI X.923
    PKCS7,        // PKCS#7
    ISO_10126     // ISO 10126
};

#endif 
