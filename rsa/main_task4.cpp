#include <iostream>
#include "WienerAttack.h"
#include "RSAService.h"

using namespace std;

// Создание уязвимого RSA ключа для демонстрации атаки
void createVulnerableKey(long long& e, long long& n, long long& d_real) {
    long long p = 103;
    long long q = 107;
    n = p * q;  // n = 11021
    long long phi = (p - 1) * (q - 1);  // phi = 10912

    d_real = 7;

    long long x, y;
    long long gcd = MathService::extendedGcd(d_real, phi, x, y);

    if (gcd != 1) {
        throw runtime_error("Не удалось создать ключ");
    }
    e = x;
    if (e < 0) e += phi;

    cout << "Создан уязвимый RSA ключ:" << endl;
    cout << "  p = " << p << ", q = " << q << endl;
    cout << "  n = " << n << endl;
    cout << "  φ(n) = " << phi << endl;
    cout << "  d (секретная) = " << d_real << " (маленькая - уязвимость!)" << endl;
    cout << "  e (открытая) = " << e << endl;
}


int main() {
    cout << "=== Демонстрация атаки Винера на RSA ===" << endl << endl;
    
    // Тест 1: Атака на уязвимый ключ
    cout << "--- Тест 1: Атака на уязвимый ключ ---" << endl;
    long long e_vuln, n_vuln, d_real;
    createVulnerableKey(e_vuln, n_vuln, d_real);
    
    cout << "\nЗапуск атаки Винера..." << endl;
    auto result = WienerAttack::attack(e_vuln, n_vuln);
    
    if (result.success) {
        cout << "\n✓ Атака успешна!" << endl;
        cout << "Найденная d = " << result.d << " (реальная d = " << d_real << ")" << endl;
        cout << "Найденная φ(n) = " << result.phi << endl;
        cout << "Совпадение: " << (result.d == d_real ? "ДА" : "НЕТ") << endl;
        
        // Проверка работоспособности найденного ключа
        long long msg = 42;
        long long encrypted = MathService::modPow(msg, e_vuln, n_vuln);
        long long decrypted = MathService::modPow(encrypted, result.d, n_vuln);
        
        cout << "\nПроверка дешифрования:" << endl;
        cout << "  Сообщение: " << msg << endl;
        cout << "  Зашифровано: " << encrypted << endl;
        cout << "  Расшифровано: " << decrypted << endl;
        cout << "  Результат: " << (msg == decrypted ? "✓ Корректно" : "✗ Ошибка") << endl;
        
        // Вывод всех подходящих дробей
        cout << "\nВычисленные подходящие дроби (k/d):" << endl;
        for (size_t i = 0; i < result.convergents.size() && i < 10; ++i) {
            cout << "  #" << i << ": " 
                 << result.convergents[i].numerator << "/" 
                 << result.convergents[i].denominator << endl;
        }
        
    } else {
        cout << "\n✗ Атака не удалась" << endl;
    }
    
    // Тест 2: Попытка атаки на защищённый ключ
    cout << "\n\n--- Тест 2: Атака на защищённый ключ ---" << endl;
    
    try {
        RSAService rsa(RSAService::PrimalityTestType::MILLER_RABIN, 0.95, 16);
        auto publicKey = rsa.getPublicKey();
        
        cout << "Защищённый ключ: (e=" << publicKey.e << ", n=" << publicKey.n << ")" << endl;
        cout << "\nЗапуск атаки Винера на защищённый ключ..." << endl;
        
        auto result2 = WienerAttack::attack(publicKey.e, publicKey.n);
        
        if (result2.success) {
            cout << "\n⚠ Атака успешна (ключ оказался уязвим)" << endl;
            cout << "Найденная d = " << result2.d << endl;
            
            // Проверка
            long long test_msg = 100;
            if (test_msg < publicKey.n) {
                long long enc = rsa.encrypt(test_msg);
                long long dec = MathService::modPow(enc, result2.d, publicKey.n);
                cout << "Проверка: " << test_msg << " -> " << enc << " -> " << dec 
                     << (test_msg == dec ? " ✓" : " ✗") << endl;
            }
        } else {
            cout << "\n✓ Атака не удалась - ключ защищён от атаки Винера" << endl;
        }
        
    } catch (const exception& e) {
        cout << "Ошибка: " << e.what() << endl;
    }
    
    // Тест 3: Ещё один пример уязвимого ключа
    cout << "\n\n--- Тест 3: Классический пример из литературы ---" << endl;
    
    long long p3 = 487, q3 = 491;
    long long n3 = p3 * q3;
    long long phi3 = (p3 - 1) * (q3 - 1);
    long long d3 = 103;  
    
    long long x, y;
    MathService::extendedGcd(d3, phi3, x, y);
    long long e3 = x;
    if (e3 < 0) e3 += phi3;
    
    cout << "Ключ: e=" << e3 << ", n=" << n3 << ", d=" << d3 << endl;
    
    auto result3 = WienerAttack::attack(e3, n3);
    
    if (result3.success) {
        cout << "✓ Атака успешна!" << endl;
        cout << "Найденная d = " << result3.d << " (реальная = " << d3 << ")" << endl;
        cout << "Совпадение: " << (result3.d == d3 ? "ДА" : "НЕТ") << endl;
    }
    
    return 0;
}
