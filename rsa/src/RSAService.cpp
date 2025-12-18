#include "RSAService.h"
#include <cmath>
#include <iostream>


RSAService::KeyGenerator::KeyGenerator(PrimalityTestType testType, 
                                       double minProbability, 
                                       int bitLength)
    : testType(testType), minProbability(minProbability), bitLength(bitLength) {
    
    rng.seed(std::time(nullptr));
    
    switch (testType) {
        case PrimalityTestType::FERMAT:
            primalityTest = std::make_unique<FermatTest>();
            break;
        case PrimalityTestType::SOLOVAY_STRASSEN:
            primalityTest = std::make_unique<SolovayStrassenTest>();
            break;
        case PrimalityTestType::MILLER_RABIN:
            primalityTest = std::make_unique<MillerRabinTest>();
            break;
    }
}

long long RSAService::KeyGenerator::generateRandomOdd(int bits) {
    std::uniform_int_distribution<long long> dist(
        1LL << (bits - 1),  // Минимум: 2^(bits-1)
        (1LL << bits) - 1   // Максимум: 2^bits - 1
    );
    
    long long num = dist(rng);
    if (num % 2 == 0) num++; // Делаем нечётным
    return num;
}

long long RSAService::KeyGenerator::generatePrime() {
    long long candidate;
    int attempts = 0;
    const int maxAttempts = 10000;
    
    do {
        candidate = generateRandomOdd(bitLength);
        attempts++;
        
        if (attempts > maxAttempts) {
            throw std::runtime_error("Не удалось сгенерировать простое число");
        }
    } while (!primalityTest->isPrime(candidate, minProbability));
    
    return candidate;
}

bool RSAService::KeyGenerator::isVulnerableToFermatAttack(long long p, long long q) {
    long long diff = std::abs(p - q);
    long long threshold = 1LL << (bitLength / 2);
    
    return diff < threshold;
}

bool RSAService::KeyGenerator::isVulnerableToWienerAttack(long long e, long long phi) {
    if (e < 65537) {
        return true;
    }
    
    long long x, y;
    long long gcd = MathService::extendedGcd(e, phi, x, y);
    if (gcd != 1) return true;
    
    long long d = x;
    if (d < 0) d += phi;
    
    return false; // Упрощённая проверка
}

long long RSAService::KeyGenerator::generatePublicExponent(long long phi) {
    long long e = 65537;
    
    if (MathService::gcd(e, phi) == 1) {
        return e;
    }
    
    std::uniform_int_distribution<long long> dist(65537, phi - 1);
    
    do {
        e = dist(rng);
        if (e % 2 == 0) e++; // Делаем нечётной
    } while (MathService::gcd(e, phi) != 1);
    
    return e;
}

void RSAService::KeyGenerator::generateKeys(PublicKey& publicKey, PrivateKey& privateKey) {
    long long p, q;
    
    do {
        p = generatePrime();
        q = generatePrime();
    } while (p == q || isVulnerableToFermatAttack(p, q));
    
    long long n = p * q;
    
    long long phi = (p - 1) * (q - 1);
    
    long long e;
    do {
        e = generatePublicExponent(phi);
    } while (isVulnerableToWienerAttack(e, phi));
    
    long long x, y;
    long long gcd = MathService::extendedGcd(e, phi, x, y);
    
    if (gcd != 1) {
        throw std::runtime_error("Не удалось вычислить секретную экспоненту");
    }
    
    long long d = x;
    if (d < 0) d += phi;
    
    publicKey.e = e;
    publicKey.n = n;
    privateKey.d = d;
    privateKey.n = n;
    
    std::cout << "Сгенерированы ключи:" << std::endl;
    std::cout << "  p = " << p << ", q = " << q << std::endl;
    std::cout << "  n = " << n << std::endl;
    std::cout << "  φ(n) = " << phi << std::endl;
    std::cout << "  e = " << e << std::endl;
    std::cout << "  d = " << d << std::endl;
}


RSAService::RSAService(PrimalityTestType testType, double minProbability, int bitLength) {
    keyGenerator = std::make_unique<KeyGenerator>(testType, minProbability, bitLength);
    generateNewKeys();
}

void RSAService::generateNewKeys() {
    keyGenerator->generateKeys(publicKey, privateKey);
}

long long RSAService::encrypt(long long message) const {
    if (message >= publicKey.n) {
        throw std::invalid_argument("Сообщение слишком большое для текущего модуля");
    }
    
    return MathService::modPow(message, publicKey.e, publicKey.n);
}

long long RSAService::decrypt(long long ciphertext) const {
    return MathService::modPow(ciphertext, privateKey.d, privateKey.n);
}
