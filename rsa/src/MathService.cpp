#include "MathService.h"
#include <cmath>

int MathService::legendreSymbol(long long a, long long p) {
    if (p < 2) {
        throw std::invalid_argument("p должно быть >= 2");
    }
    
    a = a % p;
    if (a == 0) return 0;
    
    return legendreSymbolHelper(a, p);
}

int MathService::legendreSymbolHelper(long long a, long long p) {
    long long result = modPow(a, (p - 1) / 2, p);
    
    if (result == p - 1) {
        return -1;
    }
    return result;
}

int MathService::jacobiSymbol(long long a, long long n) {
    if (n <= 0 || n % 2 == 0) {
        throw std::invalid_argument("n должно быть положительным нечётным числом");
    }
    
    a = a % n;
    int result = 1;
    
    while (a != 0) {
        while (a % 2 == 0) {
            a /= 2;
            long long n_mod_8 = n % 8;
            if (n_mod_8 == 3 || n_mod_8 == 5) {
                result = -result;
            }
        }
        
        std::swap(a, n);
        
        if (a % 4 == 3 && n % 4 == 3) {
            result = -result;
        }
        
        a = a % n;
    }
    
    if (n == 1) {
        return result;
    }
    
    return 0;
}

long long MathService::gcd(long long a, long long b) {
    a = std::abs(a);
    b = std::abs(b);
    
    while (b != 0) {
        long long temp = b;
        b = a % b;
        a = temp;
    }
    
    return a;
}

long long MathService::extendedGcd(long long a, long long b, long long& x, long long& y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    
    long long x1, y1;
    long long gcd_val = extendedGcd(b, a % b, x1, y1);
    
    x = y1;
    y = x1 - (a / b) * y1;
    
    return gcd_val;
}

long long MathService::modPow(long long base, long long exp, long long m) {
    if (m == 1) return 0;
    
    long long result = 1;
    base = base % m;
    
    if (base < 0) {
        base += m;
    }
    
    while (exp > 0) {
        if (exp % 2 == 1) {
            result = (result * base) % m;
        }
        
        exp = exp / 2;
        base = (base * base) % m;
    }
    
    return result;
}
