#ifndef CIPHER_CONTEXT_H
#define CIPHER_CONTEXT_H

#include "interfaces.h"
#include <vector>
#include <cstdint>
#include <string>
#include <memory>
#include <future>
#include <random>


class CipherContext {
private:
    std::shared_ptr<IBlockCipher> cipher_;
    CipherMode mode_;
    PaddingMode padding_;
    std::vector<uint8_t> iv_;
    std::vector<uint8_t> key_;
    std::vector<std::vector<uint8_t>> additional_params_;
    

    std::vector<uint8_t> xor_blocks(
        const std::vector<uint8_t>& a,
        const std::vector<uint8_t>& b
    );
    

    void increment_counter(std::vector<uint8_t>& counter);
    

    std::vector<uint8_t> apply_padding(
        const std::vector<uint8_t>& data,
        size_t block_size
    );
    

    std::vector<uint8_t> remove_padding(
        const std::vector<uint8_t>& data,
        size_t block_size
    );
    
    std::vector<uint8_t> encrypt_ecb(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_ecb(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_cbc(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_cbc(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_pcbc(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_pcbc(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_cfb(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_cfb(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_ofb(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_ofb(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_ctr(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_ctr(const std::vector<uint8_t>& ciphertext);
    
    std::vector<uint8_t> encrypt_random_delta(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt_random_delta(const std::vector<uint8_t>& ciphertext);

public:

    CipherContext(
        std::shared_ptr<IBlockCipher> cipher,
        const std::vector<uint8_t>& key,
        CipherMode mode,
        PaddingMode padding,
        const std::vector<uint8_t>& iv = {},
        const std::vector<std::vector<uint8_t>>& additional_params = {}
    );
    

    void encrypt(
        const std::vector<uint8_t>& plaintext,
        std::vector<uint8_t>& result
    );
    

    void decrypt(
        const std::vector<uint8_t>& ciphertext,
        std::vector<uint8_t>& result
    );
    

    std::future<std::vector<uint8_t>> encrypt_async(
        const std::vector<uint8_t>& plaintext
    );

    std::future<std::vector<uint8_t>> decrypt_async(
        const std::vector<uint8_t>& ciphertext
    );
    

    std::future<bool> encrypt_file_async(
        const std::string& input_path,
        const std::string& output_path
    );

    std::future<bool> decrypt_file_async(
        const std::string& input_path,
        const std::string& output_path
    );
    
    const std::vector<uint8_t>& get_iv() const;
    CipherMode get_mode() const;
    PaddingMode get_padding() const;
};

#endif // CIPHER_CONTEXT_H
