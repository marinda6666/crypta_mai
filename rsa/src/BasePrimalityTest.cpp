#include "BasePrimalityTest.h"
#include <stdexcept>


BasePrimalityTest::BasePrimalityTest() {
    rng.seed(std::time(nullptr));
}

bool BasePrimalityTest::isPrime(long long n, double minProbability) {
    if (minProbability < 0.5 || minProbability >= 1.0) {
        throw std::invalid_argument("Вероятность должна быть в диапазоне [0.5, 1)");
    }
    
    if (isPrimeTrival(n)) {
        return true;
    }
    
    if (n < 2 || n % 2 == 0) {
        return false;
    }
    
    int iterations = calculateIterations(minProbability);
    
    for (int i = 0; i < iterations; ++i) {
        long long a = getRandomBase(n);
        
        if (!testIteration(n, a)) {
            return false; // Композитное число
        }
    }
    
    return true; // Вероятно простое
}

int BasePrimalityTest::calculateIterations(double minProbability) const {
    double errorProb = 1.0 - minProbability;
    int k = 1;
    double currentError = 0.5;
    
    while (currentError > errorProb) {
        currentError /= 2.0;
        k++;
    }
    
    return k;
}

long long BasePrimalityTest::getRandomBase(long long n) {
    std::uniform_int_distribution<long long> dist(2, n - 2);
    return dist(rng);
}

bool BasePrimalityTest::isPrimeTrival(long long n) const {
    if (n == 2 || n == 3) return true;
    if (n < 2) return false;
    return false;
}
