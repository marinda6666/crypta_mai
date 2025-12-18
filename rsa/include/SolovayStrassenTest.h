#ifndef SOLOVAY_STRASSEN_TEST_H
#define SOLOVAY_STRASSEN_TEST_H

#include "BasePrimalityTest.h"
#include "MathService.h"

class SolovayStrassenTest : public BasePrimalityTest {
protected:
    bool testIteration(long long n, long long a) override;
};

#endif // SOLOVAY_STRASSEN_TEST_H
