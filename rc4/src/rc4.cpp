#include "rc4.h"
#include <fstream>
#include <stdexcept>
#include <cstring>

RC4::RC4() : S_(256), i_(0), j_(0), initialized_(false) {}

RC4::RC4(const std::vector<uint8_t>& key) : S_(256), i_(0), j_(0), initialized_(false) {
    setKey(key);
}

RC4::RC4(const std::string& key) : S_(256), i_(0), j_(0), initialized_(false) {
    setKey(key);
}

void RC4::setKey(const std::vector<uint8_t>& key) {
    if (key.empty() || key.size() > 256) {
        throw std::invalid_argument("Key length must be between 1 and 256 bytes");
    }
    key_ = key;  
    initializeState(key);
    initialized_ = true;
}

void RC4::setKey(const std::string& key) {
    std::vector<uint8_t> keyBytes(key.begin(), key.end());
    setKey(keyBytes);
}

void RC4::initializeState(const std::vector<uint8_t>& key) {
    for (int i = 0; i < 256; i++) {
        S_[i] = static_cast<uint8_t>(i);
    }
    
    // Key Scheduling Algorithm (KSA)
    uint8_t j = 0;
    size_t keyLength = key.size();
    
    for (int i = 0; i < 256; i++) {
        j = (j + S_[i] + key[i % keyLength]) % 256;
        std::swap(S_[i], S_[j]);
    }
    
    i_ = 0;
    j_ = 0;
}

void RC4::reinitialize() {
    if (key_.empty()) {
        throw std::runtime_error("No key available for reinitialization");
    }
    initializeState(key_);
}

uint8_t RC4::generateKeyStreamByte() {
    i_ = (i_ + 1) % 256;
    j_ = (j_ + S_[i_]) % 256;
    std::swap(S_[i_], S_[j_]);
    
    uint8_t k = S_[(S_[i_] + S_[j_]) % 256];
    return k;
}

void RC4::resetState() {
    i_ = 0;
    j_ = 0;
}

std::vector<uint8_t> RC4::process(const std::vector<uint8_t>& data) {
    if (!initialized_) {
        throw std::runtime_error("RC4 not initialized with a key");
    }
    
    std::vector<uint8_t> result(data.size());
    
    for (size_t idx = 0; idx < data.size(); idx++) {
        uint8_t keyStreamByte = generateKeyStreamByte();
        result[idx] = data[idx] ^ keyStreamByte;
    }
    
    return result;
}

std::vector<uint8_t> RC4::encrypt(const std::vector<uint8_t>& data) {
    reinitialize();
    return process(data);
}

std::vector<uint8_t> RC4::decrypt(const std::vector<uint8_t>& data) {
    reinitialize();
    return process(data);
}

std::vector<uint8_t> RC4::encrypt(const std::string& data) {
    std::vector<uint8_t> dataBytes(data.begin(), data.end());
    return encrypt(dataBytes);
}

std::string RC4::decryptToString(const std::vector<uint8_t>& data) {
    auto decrypted = decrypt(data);
    return std::string(decrypted.begin(), decrypted.end());
}

bool RC4::processFile(const std::string& inputFile, const std::string& outputFile) {
    if (!initialized_) {
        throw std::runtime_error("RC4 not initialized with a key");
    }
    
    std::ifstream input(inputFile, std::ios::binary);
    if (!input) {
        return false;
    }
    
    std::ofstream output(outputFile, std::ios::binary);
    if (!output) {
        return false;
    }
    
    reinitialize();
    
    const size_t bufferSize = 4096;
    std::vector<uint8_t> buffer(bufferSize);
    
    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), bufferSize);
        std::streamsize bytesRead = input.gcount();
        
        if (bytesRead > 0) {
            for (std::streamsize i = 0; i < bytesRead; i++) {
                uint8_t keyStreamByte = generateKeyStreamByte();
                buffer[i] ^= keyStreamByte;
            }
            
            output.write(reinterpret_cast<const char*>(buffer.data()), bytesRead);
        }
    }
    
    input.close();
    output.close();
    
    return true;
}

bool RC4::encryptFile(const std::string& inputFile, const std::string& outputFile) {
    return processFile(inputFile, outputFile);
}

bool RC4::decryptFile(const std::string& inputFile, const std::string& outputFile) {
    return processFile(inputFile, outputFile);
}

std::future<bool> RC4::encryptFileAsync(const std::string& inputFile, 
                                        const std::string& outputFile) {
    return std::async(std::launch::async, [this, inputFile, outputFile]() {
        return this->encryptFile(inputFile, outputFile);
    });
}

std::future<bool> RC4::decryptFileAsync(const std::string& inputFile, 
                                        const std::string& outputFile) {
    return std::async(std::launch::async, [this, inputFile, outputFile]() {
        return this->decryptFile(inputFile, outputFile);
    });
}
