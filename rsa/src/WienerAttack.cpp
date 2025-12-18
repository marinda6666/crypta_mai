#include "WienerAttack.h"
#include <cmath>
#include <iostream>

std::vector<long long> WienerAttack::computeContinuedFraction(long long e, long long n) {
    std::vector<long long> cf;
    long long a = e;
    long long b = n;
    
    while (b != 0) {
        long long q = a / b;
        cf.push_back(q);
        
        long long temp = b;
        b = a - q * b;
        a = temp;
    }
    
    return cf;
}

std::vector<WienerAttack::Convergent> WienerAttack::computeConvergents(
    const std::vector<long long>& cf) {
    
    std::vector<Convergent> convergents;
    
    if (cf.empty()) return convergents;
    
    long long p_prev2 = 1, p_prev1 = cf[0];
    long long q_prev2 = 0, q_prev1 = 1;
    
    convergents.emplace_back(p_prev1, q_prev1);
    
    for (size_t i = 1; i < cf.size(); ++i) {
        long long p_curr = cf[i] * p_prev1 + p_prev2;
        long long q_curr = cf[i] * q_prev1 + q_prev2;
        
        convergents.emplace_back(p_curr, q_curr);
        
        p_prev2 = p_prev1;
        p_prev1 = p_curr;
        q_prev2 = q_prev1;
        q_prev1 = q_curr;
    }
    
    return convergents;
}

bool WienerAttack::solveForPhi(long long n, long long phi_candidate, long long& phi) {
    long long sum_pq = n - phi_candidate + 1;
    
    long long discriminant = sum_pq * sum_pq - 4 * n;
    
    if (discriminant < 0) {
        return false;
    }
    
    long long sqrt_d = static_cast<long long>(std::sqrt(discriminant));
    
    if (sqrt_d * sqrt_d != discriminant) {
        return false;
    }
    
    long long p = (sum_pq + sqrt_d) / 2;
    long long q = (sum_pq - sqrt_d) / 2;
    
    if (p * q != n || p <= 1 || q <= 1) {
        return false;
    }
    
    phi = (p - 1) * (q - 1);
    
    return true;
}

bool WienerAttack::verifyCandidate(long long e, long long n, long long k, long long d, long long& phi) {
    if (k == 0 || d == 0) {
        return false;
    }
    
    long long ed_minus_1 = e * d - 1;
    
    if (ed_minus_1 % k != 0) {
        return false;
    }
    
    long long phi_candidate = ed_minus_1 / k;
    
    if (phi_candidate <= 0 || phi_candidate >= n) {
        return false;
    }
    
    if (!solveForPhi(n, phi_candidate, phi)) {
        return false;
    }
    
    long long test = MathService::modPow(2, e * d - 1, n);
    if (test != 1) {
        if ((e * d) % phi != 1) {
            return false;
        }
    }
    
    return true;
}

WienerAttack::AttackResult WienerAttack::attack(long long e, long long n) {
    AttackResult result;
    
    std::cout << "Начало атаки Винера на ключ (e=" << e << ", n=" << n << ")" << std::endl;
    
    // Шаг 1: Вычисляем цепную дробь для e/n
    std::vector<long long> cf = computeContinuedFraction(e, n);
    std::cout << "Вычислена цепная дробь, количество элементов: " << cf.size() << std::endl;
    
    // Шаг 2: Вычисляем подходящие дроби
    result.convergents = computeConvergents(cf);
    std::cout << "Вычислено подходящих дробей: " << result.convergents.size() << std::endl;
    
    // Шаг 3: Проверяем каждую подходящую дробь k/d
    for (size_t i = 0; i < result.convergents.size(); ++i) {
        long long k = result.convergents[i].numerator;
        long long d = result.convergents[i].denominator;
        
        std::cout << "Проверка подходящей дроби #" << i 
                  << ": " << k << "/" << d << std::endl;
        
        long long phi;
        if (verifyCandidate(e, n, k, d, phi)) {
            result.success = true;
            result.d = d;
            result.phi = phi;
            
            std::cout << "Атака успешна!" << std::endl;
            std::cout << "Найдена дешифрующая экспонента d = " << d << std::endl;
            std::cout << "Функция Эйлера φ(n) = " << phi << std::endl;
            
            return result;
        }
    }
    
    std::cout << "Атака не удалась - уязвимость не найдена" << std::endl;
    return result;
}
