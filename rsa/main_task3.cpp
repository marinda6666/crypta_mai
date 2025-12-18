#include <iostream>
#include "RSAService.h"

using namespace std;

int main() {
    cout << "=== Демонстрация RSA шифрования/дешифрования ===" << endl << endl;
    
    // Параметры для генерации ключей
    auto testType = RSAService::PrimalityTestType::MILLER_RABIN;
    double minProbability = 0.99;
    int bitLength = 16; // Небольшая длина для демонстрации
    
    cout << "Создание RSA сервиса с параметрами:" << endl;
    cout << "  Тест простоты: Миллер-Рабин" << endl;
    cout << "  Минимальная вероятность: " << minProbability << endl;
    cout << "  Битовая длина: " << bitLength << endl << endl;
    
    // Создаём сервис RSA
    RSAService rsa(testType, minProbability, bitLength);
    
    cout << endl;
    
    // Получаем открытый ключ
    auto publicKey = rsa.getPublicKey();
    cout << "Открытый ключ: (e=" << publicKey.e << ", n=" << publicKey.n << ")" << endl;
    
    // Тестовые сообщения
    long long messages[] = {42, 123, 999, 1234, 5678};
    
    cout << "\n=== Шифрование и дешифрование сообщений ===" << endl;
    for (long long msg : messages) {
        if (msg >= publicKey.n) {
            cout << "Сообщение " << msg << " слишком большое, пропускаем" << endl;
            continue;
        }
        
        // Шифрование
        long long encrypted = rsa.encrypt(msg);
        
        // Дешифрование
        long long decrypted = rsa.decrypt(encrypted);
        
        cout << "Сообщение: " << msg 
             << " -> Зашифровано: " << encrypted 
             << " -> Расшифровано: " << decrypted
             << (msg == decrypted ? " ✓" : " ✗") << endl;
    }
    
    // Генерация новых ключей
    cout << "\n=== Генерация новой пары ключей ===" << endl;
    rsa.generateNewKeys();
    
    publicKey = rsa.getPublicKey();
    cout << "\nНовый открытый ключ: (e=" << publicKey.e << ", n=" << publicKey.n << ")" << endl;
    
    // Проверка с новыми ключами
    long long testMsg = 100;
    if (testMsg < publicKey.n) {
        long long enc = rsa.encrypt(testMsg);
        long long dec = rsa.decrypt(enc);
        cout << "Тест: " << testMsg << " -> " << enc << " -> " << dec 
             << (testMsg == dec ? " ✓" : " ✗") << endl;
    }
    
    // Демонстрация с разными тестами простоты
    cout << "\n=== Тестирование с разными тестами простоты ===" << endl;
    
    RSAService::PrimalityTestType tests[] = {
        RSAService::PrimalityTestType::FERMAT,
        RSAService::PrimalityTestType::SOLOVAY_STRASSEN,
        RSAService::PrimalityTestType::MILLER_RABIN
    };
    
    const char* testNames[] = {"Ферма", "Соловея-Штрассена", "Миллера-Рабина"};
    
    for (int i = 0; i < 3; i++) {
        cout << "\nТест: " << testNames[i] << endl;
        RSAService rsaTest(tests[i], 0.95, 16);
        
        long long msg = 50;
        auto pk = rsaTest.getPublicKey();
        
        if (msg < pk.n) {
            long long enc = rsaTest.encrypt(msg);
            long long dec = rsaTest.decrypt(enc);
            cout << "  " << msg << " -> " << enc << " -> " << dec 
                 << (msg == dec ? " ✓" : " ✗") << endl;
        }
    }
    
    return 0;
}
