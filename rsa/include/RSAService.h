#ifndef RSA_SERVICE_H
#define RSA_SERVICE_H

#include <memory>
#include <random>
#include <ctime>
#include <stdexcept>
#include "IPrimalityTest.h"
#include "FermatTest.h"
#include "SolovayStrassenTest.h"
#include "MillerRabinTest.h"
#include "MathService.h"

class RSAService {
public:
    enum class PrimalityTestType {
        FERMAT,
        SOLOVAY_STRASSEN,
        MILLER_RABIN
    };
    
    struct PublicKey {
        long long e; // Открытая экспонента
        long long n; // Модуль
    };
    
    struct PrivateKey {
        long long d; // Секретная экспонента
        long long n; // Модуль
    };
    
    class KeyGenerator {
    public:
        KeyGenerator(PrimalityTestType testType, double minProbability, int bitLength);
        
        void generateKeys(PublicKey& publicKey, PrivateKey& privateKey);
        
    private:
        PrimalityTestType testType;
        double minProbability;
        int bitLength;
        std::mt19937_64 rng;
        std::unique_ptr<IPrimalityTest> primalityTest;
        
        long long generatePrime();
        long long generateRandomOdd(int bits);
        bool isVulnerableToFermatAttack(long long p, long long q);
        bool isVulnerableToWienerAttack(long long e, long long phi);
        long long generatePublicExponent(long long phi);
    };
    
    RSAService(PrimalityTestType testType, double minProbability, int bitLength);
    
    void generateNewKeys();
    
    long long encrypt(long long message) const;
    
    long long decrypt(long long ciphertext) const;
    
    PublicKey getPublicKey() const { return publicKey; }
    PrivateKey getPrivateKey() const { return privateKey; }
    
private:
    std::unique_ptr<KeyGenerator> keyGenerator;
    PublicKey publicKey;
    PrivateKey privateKey;
};

#endif // RSA_SERVICE_H
