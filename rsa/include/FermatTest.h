#ifndef FERMAT_TEST_H
#define FERMAT_TEST_H

#include "BasePrimalityTest.h"
#include "MathService.h"

class FermatTest : public BasePrimalityTest {
protected:
    bool testIteration(long long n, long long a) override;
};

#endif // FERMAT_TEST_H
