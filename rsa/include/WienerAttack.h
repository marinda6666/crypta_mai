#ifndef WIENER_ATTACK_H
#define WIENER_ATTACK_H

#include <vector>
#include <utility>
#include "MathService.h"

class WienerAttack {
public:
    struct Convergent {
        long long numerator;    // Числитель (k)
        long long denominator;  // Знаменатель (d)
        
        Convergent(long long num, long long denom) 
            : numerator(num), denominator(denom) {}
    };
    
    struct AttackResult {
        bool success;                        // Успешность атаки
        long long d;                         // Найденная дешифрующая экспонента
        long long phi;                       // Значение функции Эйлера φ(n)
        std::vector<Convergent> convergents; // Подходящие дроби
        
        AttackResult() : success(false), d(0), phi(0) {}
    };
    
    static AttackResult attack(long long e, long long n);
    
private:
    static std::vector<long long> computeContinuedFraction(long long e, long long n);
    
    static std::vector<Convergent> computeConvergents(const std::vector<long long>& cf);
    
    static bool verifyCandidate(long long e, long long n, long long k, long long d, long long& phi);
    
    static bool solveForPhi(long long n, long long phi_candidate, long long& phi);
};

#endif // WIENER_ATTACK_H
