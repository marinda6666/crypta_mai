#include "cipher_context.h"
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <iterator>

std::vector<uint8_t> CipherContext::xor_blocks(
    const std::vector<uint8_t>& a,
    const std::vector<uint8_t>& b
) {
    size_t size = std::min(a.size(), b.size());
    std::vector<uint8_t> result(size);
    for (size_t i = 0; i < size; ++i) {
        result[i] = a[i] ^ b[i];
    }
    return result;
}

void CipherContext::increment_counter(std::vector<uint8_t>& counter) {
    for (int i = counter.size() - 1; i >= 0; --i) {
        if (++counter[i] != 0) {
            break;
        }
    }
}

std::vector<uint8_t> CipherContext::apply_padding(
    const std::vector<uint8_t>& data,
    size_t block_size
) {
    std::vector<uint8_t> padded = data;
    size_t padding_length = block_size - (data.size() % block_size);
    
    if (padding_length == 0 || padding_length == block_size) {
        padding_length = block_size;
    }
    
    switch (padding_) {
        case PaddingMode::ZEROS:
            padded.resize(data.size() + padding_length, 0x00);
            break;
            
        case PaddingMode::PKCS7:
            padded.resize(data.size() + padding_length, 
                         static_cast<uint8_t>(padding_length));
            break;
            
        case PaddingMode::ANSI_X923:
            padded.resize(data.size() + padding_length, 0x00);
            padded.back() = static_cast<uint8_t>(padding_length);
            break;
            
        case PaddingMode::ISO_10126:
            padded.resize(data.size() + padding_length);
            std::random_device rd;
            std::mt19937 gen(rd());
            std::uniform_int_distribution<> dis(0, 255);
            for (size_t i = data.size(); i < padded.size() - 1; ++i) {
                padded[i] = static_cast<uint8_t>(dis(gen));
            }
            padded.back() = static_cast<uint8_t>(padding_length);
            break;
    }
    
    return padded;
}

std::vector<uint8_t> CipherContext::remove_padding(
    const std::vector<uint8_t>& data,
    size_t block_size
) {
    if (data.empty()) {
        return data;
    }
    
    size_t padding_length = 0;
    
    switch (padding_) {
        case PaddingMode::ZEROS:
            for (int i = static_cast<int>(data.size()) - 1; i >= 0 && data[i] == 0; --i) {
                ++padding_length;
                if (padding_length >= block_size) break;
            }
            break;
            
        case PaddingMode::PKCS7:
        case PaddingMode::ANSI_X923:
        case PaddingMode::ISO_10126:
            padding_length = data.back();
            break;
    }
    
    if (padding_length > data.size() || padding_length > block_size) {
        throw std::runtime_error("Invalid padding");
    }
    
    return std::vector<uint8_t>(data.begin(), data.end() - padding_length);
}

// ECB
std::vector<uint8_t> CipherContext::encrypt_ecb(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> padded = apply_padding(plaintext, block_size);
    std::vector<uint8_t> ciphertext;
    
    for (size_t i = 0; i < padded.size(); i += block_size) {
        std::vector<uint8_t> block(padded.begin() + i, padded.begin() + i + block_size);
        auto encrypted = cipher_->encrypt_block(block);
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_ecb(const std::vector<uint8_t>& ciphertext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> plaintext;
    
    for (size_t i = 0; i < ciphertext.size(); i += block_size) {
        std::vector<uint8_t> block(ciphertext.begin() + i, ciphertext.begin() + i + block_size);
        auto decrypted = cipher_->decrypt_block(block);
        plaintext.insert(plaintext.end(), decrypted.begin(), decrypted.end());
    }
    
    return remove_padding(plaintext, block_size);
}

// CBC
std::vector<uint8_t> CipherContext::encrypt_cbc(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> padded = apply_padding(plaintext, block_size);
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> prev = iv_;
    
    for (size_t i = 0; i < padded.size(); i += block_size) {
        std::vector<uint8_t> block(padded.begin() + i, padded.begin() + i + block_size);
        block = xor_blocks(block, prev);
        auto encrypted = cipher_->encrypt_block(block);
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
        prev = encrypted;
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_cbc(const std::vector<uint8_t>& ciphertext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> prev = iv_;
    
    for (size_t i = 0; i < ciphertext.size(); i += block_size) {
        std::vector<uint8_t> block(ciphertext.begin() + i, ciphertext.begin() + i + block_size);
        auto decrypted = cipher_->decrypt_block(block);
        decrypted = xor_blocks(decrypted, prev);
        plaintext.insert(plaintext.end(), decrypted.begin(), decrypted.end());
        prev = block;
    }
    
    return remove_padding(plaintext, block_size);
}

// PCBC
std::vector<uint8_t> CipherContext::encrypt_pcbc(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> padded = apply_padding(plaintext, block_size);
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> prev_xor = iv_;
    
    for (size_t i = 0; i < padded.size(); i += block_size) {
        std::vector<uint8_t> block(padded.begin() + i, padded.begin() + i + block_size);
        auto input = xor_blocks(block, prev_xor);
        auto encrypted = cipher_->encrypt_block(input);
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
        prev_xor = xor_blocks(block, encrypted);
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_pcbc(const std::vector<uint8_t>& ciphertext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> prev_xor = iv_;
    
    for (size_t i = 0; i < ciphertext.size(); i += block_size) {
        std::vector<uint8_t> block(ciphertext.begin() + i, ciphertext.begin() + i + block_size);
        auto decrypted = cipher_->decrypt_block(block);
        decrypted = xor_blocks(decrypted, prev_xor);
        plaintext.insert(plaintext.end(), decrypted.begin(), decrypted.end());
        prev_xor = xor_blocks(decrypted, block);
    }
    
    return remove_padding(plaintext, block_size);
}

// CFB
std::vector<uint8_t> CipherContext::encrypt_cfb(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> prev = iv_;
    
    size_t pos = 0;
    while (pos < plaintext.size()) {
        size_t current_size = std::min(block_size, plaintext.size() - pos);
        std::vector<uint8_t> block(plaintext.begin() + pos, plaintext.begin() + pos + current_size);
        
        auto encrypted_iv = cipher_->encrypt_block(prev);
        auto encrypted_block = xor_blocks(block, std::vector<uint8_t>(encrypted_iv.begin(), encrypted_iv.begin() + current_size));
        ciphertext.insert(ciphertext.end(), encrypted_block.begin(), encrypted_block.end());
        
        prev = std::vector<uint8_t>(encrypted_block.begin(), encrypted_block.end());
        prev.resize(block_size, 0);
        pos += current_size;
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_cfb(const std::vector<uint8_t>& ciphertext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> prev = iv_;
    
    size_t pos = 0;
    while (pos < ciphertext.size()) {
        size_t current_size = std::min(block_size, ciphertext.size() - pos);
        std::vector<uint8_t> block(ciphertext.begin() + pos, ciphertext.begin() + pos + current_size);
        
        auto encrypted_iv = cipher_->encrypt_block(prev);
        auto decrypted_block = xor_blocks(block, std::vector<uint8_t>(encrypted_iv.begin(), encrypted_iv.begin() + current_size));
        plaintext.insert(plaintext.end(), decrypted_block.begin(), decrypted_block.end());
        
        prev = block;
        prev.resize(block_size, 0);
        pos += current_size;
    }
    
    return plaintext;
}

// OFB
std::vector<uint8_t> CipherContext::encrypt_ofb(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> prev = iv_;
    
    size_t pos = 0;
    while (pos < plaintext.size()) {
        size_t current_size = std::min(block_size, plaintext.size() - pos);
        std::vector<uint8_t> block(plaintext.begin() + pos, plaintext.begin() + pos + current_size);
        
        prev = cipher_->encrypt_block(prev);
        auto encrypted = xor_blocks(block, std::vector<uint8_t>(prev.begin(), prev.begin() + current_size));
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
        pos += current_size;
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_ofb(const std::vector<uint8_t>& ciphertext) {
    return encrypt_ofb(ciphertext);
}

// CTR
std::vector<uint8_t> CipherContext::encrypt_ctr(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> counter = iv_;
    
    size_t pos = 0;
    while (pos < plaintext.size()) {
        size_t current_size = std::min(block_size, plaintext.size() - pos);
        std::vector<uint8_t> block(plaintext.begin() + pos, plaintext.begin() + pos + current_size);
        
        auto encrypted_counter = cipher_->encrypt_block(counter);
        auto encrypted = xor_blocks(block, std::vector<uint8_t>(encrypted_counter.begin(), encrypted_counter.begin() + current_size));
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
        
        increment_counter(counter);
        pos += current_size;
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_ctr(const std::vector<uint8_t>& ciphertext) {
    return encrypt_ctr(ciphertext);
}

// Random Delta
std::vector<uint8_t> CipherContext::encrypt_random_delta(const std::vector<uint8_t>& plaintext) {
    size_t block_size = cipher_->get_block_size();
    std::vector<uint8_t> padded = apply_padding(plaintext, block_size);
    std::vector<uint8_t> ciphertext;
    
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    
    std::vector<uint8_t> delta(block_size);
    for (auto& byte : delta) {
        byte = static_cast<uint8_t>(dis(gen));
    }
    
    ciphertext.insert(ciphertext.end(), delta.begin(), delta.end());
    
    std::vector<uint8_t> prev = iv_;
    
    size_t pos = 0;
    while (pos < padded.size()) {
        std::vector<uint8_t> block(padded.begin() + pos, padded.begin() + pos + block_size);
        
        block = xor_blocks(block, delta);
        block = xor_blocks(block, prev);
        
        auto encrypted = cipher_->encrypt_block(block);
        ciphertext.insert(ciphertext.end(), encrypted.begin(), encrypted.end());
        prev = encrypted;
        pos += block_size;
    }
    
    return ciphertext;
}

std::vector<uint8_t> CipherContext::decrypt_random_delta(const std::vector<uint8_t>& ciphertext) {
    size_t block_size = cipher_->get_block_size();
    
    if (ciphertext.size() < block_size) {
        throw std::runtime_error("Ciphertext too short for Random Delta mode");
    }
    
    std::vector<uint8_t> delta(ciphertext.begin(), ciphertext.begin() + block_size);
    
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> prev = iv_;
    
    size_t pos = block_size;
    while (pos < ciphertext.size()) {
        std::vector<uint8_t> block(ciphertext.begin() + pos, ciphertext.begin() + pos + block_size);
        
        auto decrypted = cipher_->decrypt_block(block);
        decrypted = xor_blocks(decrypted, prev);
        decrypted = xor_blocks(decrypted, delta);
        
        plaintext.insert(plaintext.end(), decrypted.begin(), decrypted.end());
        prev = block;
        pos += block_size;
    }
    
    return remove_padding(plaintext, block_size);
}

CipherContext::CipherContext(
    std::shared_ptr<IBlockCipher> cipher,
    const std::vector<uint8_t>& key,
    CipherMode mode,
    PaddingMode padding,
    const std::vector<uint8_t>& iv,
    const std::vector<std::vector<uint8_t>>& additional_params
) : cipher_(cipher),
    mode_(mode),
    padding_(padding),
    key_(key),
    additional_params_(additional_params)
{
    cipher_->set_encryption_key(key);
    cipher_->set_decryption_key(key);
    
    if (!iv.empty()) {
        iv_ = iv;
    } else if (mode != CipherMode::ECB) {
        size_t block_size = cipher_->get_block_size();
        iv_.resize(block_size);
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, 255);
        for (auto& byte : iv_) {
            byte = static_cast<uint8_t>(dis(gen));
        }
    }
}

void CipherContext::encrypt(
    const std::vector<uint8_t>& plaintext,
    std::vector<uint8_t>& result
) {
    switch (mode_) {
        case CipherMode::ECB: result = encrypt_ecb(plaintext); break;
        case CipherMode::CBC: result = encrypt_cbc(plaintext); break;
        case CipherMode::PCBC: result = encrypt_pcbc(plaintext); break;
        case CipherMode::CFB: result = encrypt_cfb(plaintext); break;
        case CipherMode::OFB: result = encrypt_ofb(plaintext); break;
        case CipherMode::CTR: result = encrypt_ctr(plaintext); break;
        case CipherMode::RANDOM_DELTA: result = encrypt_random_delta(plaintext); break;
    }
}

void CipherContext::decrypt(
    const std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& result
) {
    switch (mode_) {
        case CipherMode::ECB: result = decrypt_ecb(ciphertext); break;
        case CipherMode::CBC: result = decrypt_cbc(ciphertext); break;
        case CipherMode::PCBC: result = decrypt_pcbc(ciphertext); break;
        case CipherMode::CFB: result = decrypt_cfb(ciphertext); break;
        case CipherMode::OFB: result = decrypt_ofb(ciphertext); break;
        case CipherMode::CTR: result = decrypt_ctr(ciphertext); break;
        case CipherMode::RANDOM_DELTA: result = decrypt_random_delta(ciphertext); break;
    }
}

std::future<std::vector<uint8_t>> CipherContext::encrypt_async(
    const std::vector<uint8_t>& plaintext
) {
    return std::async(std::launch::async, [this, plaintext]() {
        std::vector<uint8_t> result;
        encrypt(plaintext, result);
        return result;
    });
}

std::future<std::vector<uint8_t>> CipherContext::decrypt_async(
    const std::vector<uint8_t>& ciphertext
) {
    return std::async(std::launch::async, [this, ciphertext]() {
        std::vector<uint8_t> result;
        decrypt(ciphertext, result);
        return result;
    });
}

std::future<bool> CipherContext::encrypt_file_async(
    const std::string& input_path,
    const std::string& output_path
) {
    return std::async(std::launch::async, [this, input_path, output_path]() -> bool {
        try {
            std::ifstream input(input_path, std::ios::binary);
            if (!input) return false;
            
            std::vector<uint8_t> data(
                (std::istreambuf_iterator<char>(input)),
                std::istreambuf_iterator<char>()
            );
            input.close();
            
            std::vector<uint8_t> encrypted;
            encrypt(data, encrypted);
            
            std::ofstream output(output_path, std::ios::binary);
            if (!output) return false;
            
            output.write(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
            output.close();
            
            return true;
        } catch (...) {
            return false;
        }
    });
}

std::future<bool> CipherContext::decrypt_file_async(
    const std::string& input_path,
    const std::string& output_path
) {
    return std::async(std::launch::async, [this, input_path, output_path]() -> bool {
        try {
            std::ifstream input(input_path, std::ios::binary);
            if (!input) return false;
            
            std::vector<uint8_t> data(
                (std::istreambuf_iterator<char>(input)),
                std::istreambuf_iterator<char>()
            );
            input.close();
            
            std::vector<uint8_t> decrypted;
            decrypt(data, decrypted);
            
            std::ofstream output(output_path, std::ios::binary);
            if (!output) return false;
            
            output.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
            output.close();
            
            return true;
        } catch (...) {
            return false;
        }
    });
}

const std::vector<uint8_t>& CipherContext::get_iv() const { return iv_; }
CipherMode CipherContext::get_mode() const { return mode_; }
PaddingMode CipherContext::get_padding() const { return padding_; }
