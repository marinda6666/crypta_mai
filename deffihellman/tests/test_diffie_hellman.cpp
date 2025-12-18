#include "diffie_hellman.h"
#include "rc4.h"

#include <iostream>
#include <iomanip>
#include <vector>
#include <cassert>

void printKey(const std::vector<uint8_t>& key, const std::string& name) {
    std::cout << name << ": ";
    for (uint8_t byte : key) {
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<int>(byte);
    }
    std::cout << std::dec << std::endl;
}

void testDiffieHellman() {
    std::cout << "=== Test 1: Basic Diffie-Hellman Key Exchange ===" << std::endl;

    auto params = DiffieHellman::generateSafeParameters(24);
    std::cout << "Generated parameters:" << std::endl;
    std::cout << " Prime (p): " << params.first << std::endl;
    std::cout << " Generator (g): " << params.second << std::endl;

    // Алиса
    DiffieHellman alice(params.first, params.second);
    alice.generatePrivateKey();
    uint64_t alicePublic = alice.getPublicKey();
    std::cout << "\nAlice's public key: " << alicePublic << std::endl;

    // Боб
    DiffieHellman bob(params.first, params.second);
    bob.generatePrivateKey();
    uint64_t bobPublic = bob.getPublicKey();
    std::cout << "Bob's public key: " << bobPublic << std::endl;

    // Обмен ключами
    uint64_t aliceSecret = alice.computeSharedSecret(bobPublic);
    uint64_t bobSecret   = bob.computeSharedSecret(alicePublic);

    std::cout << "\nShared secrets:" << std::endl;
    std::cout << " Alice computed: " << aliceSecret << std::endl;
    std::cout << " Bob computed: " << bobSecret << std::endl;

    assert(aliceSecret == bobSecret);
    std::cout << "✓ Shared secrets match!" << std::endl;

    // Получение симметричного ключа
    auto aliceKey = alice.deriveSymmetricKey(32);
    auto bobKey   = bob.deriveSymmetricKey(32);

    std::cout << "\nDerived symmetric keys (32 bytes):" << std::endl;
    printKey(aliceKey, " Alice's key");
    printKey(bobKey,   " Bob's key");

    assert(aliceKey == bobKey);
    std::cout << "✓ Symmetric keys match!" << std::endl;
}

void testKeyDerivation() {
    std::cout << "\n=== Test 2: Key Derivation for Different Lengths ===" << std::endl;

    auto params = DiffieHellman::generateSafeParameters(24);
    DiffieHellman alice(params.first, params.second);
    DiffieHellman bob(params.first, params.second);

    alice.generatePrivateKey();
    bob.generatePrivateKey();

    alice.computeSharedSecret(bob.getPublicKey());
    bob.computeSharedSecret(alice.getPublicKey());

    std::vector<size_t> keyLengths = {16, 24, 32, 48, 64, 512, 4096};

    for (size_t length : keyLengths) {
        auto aliceKey = alice.deriveSymmetricKey(length);
        auto bobKey   = bob.deriveSymmetricKey(length);

        std::cout << "\nKey length: " << length << " bytes" << std::endl;
        printKey(aliceKey, " Key");

        assert(aliceKey == bobKey);
        std::cout << " ✓ Keys match" << std::endl;
    }
}

void testDiffieHellmanWithRC4() {
    std::cout << "\n=== Test 3: Diffie-Hellman + RC4 Encryption ===" << std::endl;

    // Генерация параметров DH
    auto params = DiffieHellman::generateSafeParameters(24);
    DiffieHellman alice(params.first, params.second);
    DiffieHellman bob(params.first, params.second);

    // Генерация закрытых ключей
    alice.generatePrivateKey();
    bob.generatePrivateKey();

    // Вычисление общего секрета
    uint64_t aliceSecret = alice.computeSharedSecret(bob.getPublicKey());
    uint64_t bobSecret   = bob.computeSharedSecret(alice.getPublicKey());

    assert(aliceSecret == bobSecret);
    std::cout << "✓ Shared secrets match!" << std::endl;

    // Производная симметричного ключа (32 байта)
    auto aliceKey = alice.deriveSymmetricKey(32);
    auto bobKey   = bob.deriveSymmetricKey(32);
    assert(aliceKey == bobKey);
    std::cout << "✓ Symmetric keys match!" << std::endl;

    // Превращаем ключ в строку для RC4
    std::string rc4KeyStr(aliceKey.begin(), aliceKey.end());

    // Инициализируем RC4 у Алисы и Боба одинаковым ключом
    RC4 aliceRC4(rc4KeyStr);
    RC4 bobRC4(rc4KeyStr);

    // Сообщение, которое Алиса отправляет Бобу
    std::string message = "Hello from Alice via Diffie-Hellman + RC4!";
    std::cout << "Original message: " << message << std::endl;

    // Алиса шифрует сообщение
    auto ciphertext = aliceRC4.encrypt(message);

    // Боб расшифровывает сообщение
    std::string decrypted = bobRC4.decryptToString(ciphertext);

    std::cout << "Decrypted message: " << decrypted << std::endl;

    assert(decrypted == message);
    std::cout << "✓ RC4 encryption/decryption with DH-derived key works!" << std::endl;
}

int main() {
    try {
        std::cout << "Diffie-Hellman Protocol Implementation Test" << std::endl;
        std::cout << "===========================================" << std::endl;

        testDiffieHellman();
        testKeyDerivation();
        testDiffieHellmanWithRC4();

        std::cout << "\n===========================================" << std::endl;
        std::cout << "All tests passed successfully!" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
