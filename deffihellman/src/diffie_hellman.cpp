#include "diffie_hellman.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>

DiffieHellman::DiffieHellman(uint64_t prime, uint64_t generator)
    : prime_(prime), generator_(generator), privateKey_(0), sharedSecret_(0) {
    if (prime == 0 || generator == 0) {
        auto params = generateSafeParameters();
        prime_ = params.first;
        generator_ = params.second;
    }
}

uint64_t DiffieHellman::modPow(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t result = 1;
    base %= mod;
    
    while (exp > 0) {
        if (exp & 1) {
            result = static_cast<__uint128_t>(result) * base % mod;
        }
        base = static_cast<__uint128_t>(base) * base % mod;
        exp >>= 1;
    }
    
    return result;
}

bool DiffieHellman::isPrime(uint64_t n, int k) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if (n % 2 == 0) return false;
    
    uint64_t d = n - 1;
    int r = 0;
    while (d % 2 == 0) {
        d /= 2;
        r++;
    }
    
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis(2, n - 2);
    
    for (int i = 0; i < k; i++) {
        uint64_t a = dis(gen);
        uint64_t x = modPow(a, d, n);
        
        if (x == 1 || x == n - 1) continue;
        
        bool composite = true;
        for (int j = 0; j < r - 1; j++) {
            x = static_cast<__uint128_t>(x) * x % n;
            if (x == n - 1) {
                composite = false;
                break;
            }
        }
        
        if (composite) return false;
    }
    
    return true;
}

uint64_t DiffieHellman::generatePrime(int bits) {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis(1ULL << (bits - 1), (1ULL << bits) - 1);
    
    while (true) {
        uint64_t candidate = dis(gen) | 1;
        if (isPrime(candidate)) {
            return candidate;
        }
    }
}

uint64_t DiffieHellman::findPrimitiveRoot(uint64_t p) {
    if (p == 2) return 1;
    
    std::vector<uint64_t> factors;
    uint64_t phi = p - 1;
    uint64_t n = phi;
    
    for (uint64_t i = 2; i * i <= n; i++) {
        if (n % i == 0) {
            factors.push_back(i);
            while (n % i == 0) n /= i;
        }
    }
    if (n > 1) factors.push_back(n);
    
    for (uint64_t g = 2; g < p; g++) {
        bool is_primitive = true;
        for (uint64_t factor : factors) {
            if (modPow(g, phi / factor, p) == 1) {
                is_primitive = false;
                break;
            }
        }
        if (is_primitive) return g;
    }
    
    return 2; 
}

std::pair<uint64_t, uint64_t> DiffieHellman::generateSafeParameters(int bits) {
    uint64_t p = generatePrime(bits);
    uint64_t g = findPrimitiveRoot(p);
    return {p, g};
}

void DiffieHellman::generatePrivateKey() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis(2, prime_ - 2);
    privateKey_ = dis(gen);
}

uint64_t DiffieHellman::getPublicKey() const {
    if (privateKey_ == 0) {
        throw std::runtime_error("Private key not generated");
    }
    return modPow(generator_, privateKey_, prime_);
}

uint64_t DiffieHellman::computeSharedSecret(uint64_t otherPublicKey) {
    if (privateKey_ == 0) {
        throw std::runtime_error("Private key not generated");
    }
    sharedSecret_ = modPow(otherPublicKey, privateKey_, prime_);
    return sharedSecret_;
}

std::vector<uint8_t> DiffieHellman::deriveSymmetricKey(size_t keyLength) {
    if (sharedSecret_ == 0) {
        throw std::runtime_error("Shared secret not computed");
    }
    
    std::vector<uint8_t> key(keyLength);
    uint64_t seed = sharedSecret_;
    
    for (size_t i = 0; i < keyLength; i++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        key[i] = static_cast<uint8_t>(seed % 256);
    }
    
    return key;
}
