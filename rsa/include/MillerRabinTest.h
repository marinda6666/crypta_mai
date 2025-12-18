#ifndef MILLER_RABIN_TEST_H
#define MILLER_RABIN_TEST_H

#include "BasePrimalityTest.h"
#include "MathService.h"

class MillerRabinTest : public BasePrimalityTest {
protected:
    bool testIteration(long long n, long long a) override;
};

#endif // MILLER_RABIN_TEST_H
