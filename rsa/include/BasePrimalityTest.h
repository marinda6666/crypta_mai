#ifndef BASE_PRIMALITY_TEST_H
#define BASE_PRIMALITY_TEST_H

#include "IPrimalityTest.h"
#include <random>
#include <ctime>

class BasePrimalityTest : public IPrimalityTest {
public:
    BasePrimalityTest();
    virtual ~BasePrimalityTest() = default;
    
    bool isPrime(long long n, double minProbability) override;
    
protected:
    virtual bool testIteration(long long n, long long a) = 0;
    
    int calculateIterations(double minProbability) const;
    long long getRandomBase(long long n);
    bool isPrimeTrival(long long n) const;
    
    std::mt19937_64 rng;
};

#endif // BASE_PRIMALITY_TEST_H
