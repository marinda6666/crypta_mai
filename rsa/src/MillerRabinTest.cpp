#include "MillerRabinTest.h"

bool MillerRabinTest::testIteration(long long n, long long a) {
    long long d = n - 1;
    int s = 0;
    
    while (d % 2 == 0) {
        d /= 2;
        s++;
    }
    
    long long x = MathService::modPow(a, d, n);
    
    if (x == 1 || x == n - 1) {
        return true;
    }
    
    for (int i = 0; i < s - 1; ++i) {
        x = MathService::modPow(x, 2, n);
        
        if (x == n - 1) {
            return true;
        }
    }
    
    return false;
}
