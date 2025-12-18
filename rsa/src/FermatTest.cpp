#include "FermatTest.h"

bool FermatTest::testIteration(long long n, long long a) {
    long long result = MathService::modPow(a, n - 1, n);
    return result == 1;
}
