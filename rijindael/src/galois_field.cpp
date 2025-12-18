#include "galois_field.h"

uint8_t GaloisField::add(uint8_t a, uint8_t b) {
    return a ^ b;
}

uint16_t GaloisField::multiplyPolynomials(uint16_t a, uint16_t b) {
    uint16_t result = 0;
    while (b > 0) {
        if (b & 1) {
            result ^= a;
        }
        a <<= 1;
        b >>= 1;
    }
    return result;
}

int GaloisField::degree(uint64_t polynomial) {
    if (polynomial == 0) return -1;
    int deg = 0;
    while (polynomial > 1) {
        polynomial >>= 1;
        deg++;
    }
    return deg;
}

uint16_t GaloisField::modulo(uint16_t dividend, uint16_t divisor) {
    if (divisor == 0) return dividend;
    int divisorDegree = degree(divisor);
    while (degree(dividend) >= divisorDegree) {
        int shift = degree(dividend) - divisorDegree;
        dividend ^= (divisor << shift);
    }
    return dividend;
}

uint8_t GaloisField::multiply(uint8_t a, uint8_t b, uint8_t modulus) {
    validateModulus(modulus);
    if (a == 0 || b == 0) return 0;
    
    uint16_t result = 0;
    uint16_t temp_a = a;
    uint16_t temp_b = b;
    
    while (temp_b > 0) {
        if (temp_b & 1) {
            result ^= temp_a;
        }
        temp_a <<= 1;
        temp_b >>= 1;
    }
    
    uint16_t mod = 0x100 | modulus;
    return static_cast<uint8_t>(modulo(result, mod));
}

uint8_t GaloisField::inverse(uint8_t element, uint8_t modulus) {
    validateModulus(modulus);
    if (element == 0) {
        throw std::invalid_argument("Zero has no inverse in GF(2^8)");
    }
    
    uint16_t mod = 0x100 | modulus;
    uint16_t r0 = mod;
    uint16_t r1 = element;
    uint16_t t0 = 0;
    uint16_t t1 = 1;
    
    while (r1 != 0) {
        int r0_deg = degree(r0);
        int r1_deg = degree(r1);
        if (r0_deg < r1_deg) break;
        
        uint16_t quotient = 0;
        uint16_t temp_r0 = r0;
        
        while (degree(temp_r0) >= r1_deg) {
            int shift = degree(temp_r0) - r1_deg;
            quotient ^= (1 << shift);
            temp_r0 ^= (r1 << shift);
        }
        
        uint16_t new_r = r0 ^ multiplyPolynomials(quotient, r1);
        uint16_t new_t = t0 ^ multiplyPolynomials(quotient, t1);
        
        r0 = r1;
        r1 = new_r;
        t0 = t1;
        t1 = new_t;
    }
    
    if (r0 == 1) {
        return static_cast<uint8_t>(t0 & 0xFF);
    }
    
    throw std::invalid_argument("Element has no inverse");
}

bool GaloisField::isIrreducible(uint16_t polynomial) {
    if (degree(polynomial) != 8) return false;
    if ((polynomial & 1) == 0) return false;
    
    std::vector<uint16_t> divisors = {
        0b111,    // x^2+x+1
        0b1011,   // x^3+x+1
        0b1101,   // x^3+x^2+1
        0b10011,  // x^4+x+1
        0b11001   // x^4+x^3+1
    };
    
    for (uint16_t divisor : divisors) {
        if (modulo(polynomial, divisor) == 0) return false;
    }
    return true;
}

std::vector<uint16_t> GaloisField::getAllIrreduciblePolynomials() {
    std::vector<uint16_t> result;
    for (uint16_t poly = 0x100; poly < 0x200; poly++) {
        if (isIrreducible(poly)) {
            result.push_back(poly);
        }
    }
    return result;
}

std::vector<uint16_t> GaloisField::factorize(uint64_t polynomial) {
    std::vector<uint16_t> factors;
    if (polynomial == 0 || polynomial == 1) return factors;
    
    while ((polynomial & 1) == 0) {
        factors.push_back(0b10);
        polynomial >>= 1;
    }
    
    std::vector<uint16_t> primes = {0b11, 0b111, 0b1011, 0b1101, 0b10011, 0b11001};
    
    for (uint16_t prime : primes) {
        while (degree(polynomial) >= degree(prime) && modulo(static_cast<uint16_t>(polynomial), prime) == 0) {
            factors.push_back(prime);
            uint64_t quotient = 0;
            uint64_t temp = polynomial;
            int prime_deg = degree(prime);
            
            while (degree(temp) >= prime_deg) {
                int shift = degree(temp) - prime_deg;
                quotient |= (1ULL << shift);
                temp ^= (static_cast<uint64_t>(prime) << shift);
            }
            polynomial = quotient;
        }
    }
    
    if (polynomial > 1) {
        factors.push_back(static_cast<uint16_t>(polynomial));
    }
    return factors;
}

void GaloisField::validateModulus(uint8_t modulus) {
    uint16_t fullModulus = 0x100 | modulus;
    if (!isIrreducible(fullModulus)) {
        throw ReduciblePolynomialException("Modulus polynomial is reducible over GF(2^8)");
    }
}
