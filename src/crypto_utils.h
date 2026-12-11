#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <vector>
#include <cstddef>
#include <cstring>
#include <openssl/crypto.h>
#include <gmpxx.h>
#include <gmp.h>

#include "bayer_groth_shuffle.h"

void getRandomBytesFromDevice(unsigned char* buffer, size_t size);

[[nodiscard]] std::vector<unsigned char> getRandomBytesFromDevice(size_t size);

void secureClearBytes(unsigned char* buffer, size_t size) noexcept;

void secureClearMpz(mpz_class& val) noexcept;

template<typename T>
void secureClear(T& obj) noexcept {
    OPENSSL_cleanse(&obj, sizeof(T));
}

template<>
inline void secureClear<mpz_class>(mpz_class& obj) noexcept {
    secureClearMpz(obj);
}

inline void secureClearCiphertext(BayerGroth::Ciphertext& ct) noexcept {
    secureClear(ct.a);
    secureClear(ct.b);
}

#endif // CRYPTO_UTILS_H
