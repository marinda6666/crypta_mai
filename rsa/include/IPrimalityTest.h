#ifndef IPRIMALITY_TEST_H
#define IPRIMALITY_TEST_H

class IPrimalityTest {
public:
    virtual ~IPrimalityTest() = default;
    
    virtual bool isPrime(long long n, double minProbability) = 0;
};

#endif // IPRIMALITY_TEST_H
