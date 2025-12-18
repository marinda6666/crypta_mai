#include "SolovayStrassenTest.h"

bool SolovayStrassenTest::testIteration(long long n, long long a) {
    int jacobi = MathService::jacobiSymbol(a, n);
    
    long long exp = MathService::modPow(a, (n - 1) / 2, n);
    
    long long jacobiMod = jacobi < 0 ? n + jacobi : jacobi;
    
    return exp == jacobiMod;
}
