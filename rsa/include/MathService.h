#ifndef MATH_SERVICE_H
#define MATH_SERVICE_H

#include <iostream>
#include <stdexcept>

class MathService {
public:
    static int legendreSymbol(long long a, long long p);
    
    static int jacobiSymbol(long long a, long long n);
    
    static long long gcd(long long a, long long b);
    
    static long long extendedGcd(long long a, long long b, long long& x, long long& y);
    
    static long long modPow(long long base, long long exp, long long m);

private:
    static int legendreSymbolHelper(long long a, long long p);
};

#endif // MATH_SERVICE_H
