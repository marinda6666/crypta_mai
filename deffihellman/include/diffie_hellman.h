#ifndef DIFFIE_HELLMAN_H
#define DIFFIE_HELLMAN_H

#include <cstdint>
#include <vector>
#include <random>

class DiffieHellman {
public:
    DiffieHellman(uint64_t prime = 0, uint64_t generator = 0);
    
    static std::pair<uint64_t, uint64_t> generateSafeParameters(int bits = 32);
    
    void generatePrivateKey();
    
    uint64_t getPublicKey() const;
    
    uint64_t computeSharedSecret(uint64_t otherPublicKey);
    
    uint64_t getPrime() const { return prime_; }
    uint64_t getGenerator() const { return generator_; }
    
    std::vector<uint8_t> deriveSymmetricKey(size_t keyLength = 32);

private:
    uint64_t prime_;           // p 
    uint64_t generator_;       // g
    uint64_t privateKey_;      // a || b
    uint64_t sharedSecret_;    
    
    static uint64_t modPow(uint64_t base, uint64_t exp, uint64_t mod);
    
    static bool isPrime(uint64_t n, int k = 5);
    
    static uint64_t generatePrime(int bits);
    
    static uint64_t findPrimitiveRoot(uint64_t p);
};

#endif // DIFFIE_HELLMAN_H
