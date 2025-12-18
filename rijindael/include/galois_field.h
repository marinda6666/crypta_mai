#ifndef GALOIS_FIELD_H
#define GALOIS_FIELD_H

#include <cstdint>
#include <vector>
#include <stdexcept>

class ReduciblePolynomialException : public std::runtime_error {
public:
    explicit ReduciblePolynomialException(const std::string& message)
        : std::runtime_error(message) {}
};

class GaloisField {
public:
    static uint8_t add(uint8_t a, uint8_t b);
    static uint8_t multiply(uint8_t a, uint8_t b, uint8_t modulus);
    static uint8_t inverse(uint8_t element, uint8_t modulus);
    static bool isIrreducible(uint16_t polynomial);
    static std::vector<uint16_t> getAllIrreduciblePolynomials();
    static std::vector<uint16_t> factorize(uint64_t polynomial);

private:
    static uint16_t multiplyPolynomials(uint16_t a, uint16_t b);
    static uint16_t modulo(uint16_t dividend, uint16_t divisor);
    static int degree(uint64_t polynomial);
    static void validateModulus(uint8_t modulus);
};

#endif // GALOIS_FIELD_H
