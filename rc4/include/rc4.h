#ifndef RC4_H
#define RC4_H

#include <vector>
#include <string>
#include <cstdint>
#include <future>

class RC4 {
public:
    RC4();
    explicit RC4(const std::vector<uint8_t>& key);
    explicit RC4(const std::string& key);
    
    void setKey(const std::vector<uint8_t>& key);
    void setKey(const std::string& key);
    
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data);
    
    std::vector<uint8_t> encrypt(const std::string& data);
    std::string decryptToString(const std::vector<uint8_t>& data);
    
    std::future<bool> encryptFileAsync(const std::string& inputFile, 
                                       const std::string& outputFile);
    std::future<bool> decryptFileAsync(const std::string& inputFile, 
                                       const std::string& outputFile);
    
    bool encryptFile(const std::string& inputFile, const std::string& outputFile);
    bool decryptFile(const std::string& inputFile, const std::string& outputFile);
    
private:
    std::vector<uint8_t> key_;  
    std::vector<uint8_t> S_;   
    uint8_t i_;                 // i
    uint8_t j_;                 // j
    bool initialized_;          
    
    // Key Scheduling Algorithm (KSA)
    void initializeState(const std::vector<uint8_t>& key);
    
    void reinitialize();
    
    // Pseudo-Random Generation Algorithm (PRGA)
    uint8_t generateKeyStreamByte();
    
    void resetState();
    
    std::vector<uint8_t> process(const std::vector<uint8_t>& data);
    
    bool processFile(const std::string& inputFile, const std::string& outputFile);
};

#endif 
