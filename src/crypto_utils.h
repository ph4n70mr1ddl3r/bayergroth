#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <vector>
#include <cstddef>
#include <cstring>
#include <type_traits>
#include <openssl/crypto.h>
#include <gmpxx.h>
#include <gmp.h>

#include "bayer_groth_shuffle.h"

void getRandomBytesFromDevice(unsigned char* buffer, size_t size);

[[nodiscard]] std::vector<unsigned char> getRandomBytesFromDevice(size_t size);

void secureClearBytes(unsigned char* buffer, size_t size) noexcept;

void secureClearMpz(mpz_class& val) noexcept;

// Clears single values / arrays of trivially copyable types in place.
// Deliberately NOT a catch-all: blindly OPENSSL_cleanse'ing arbitrary
// structs (as this helper used to do) would corrupt class types. mpz_class
// gets its own overloads below (its limbs live on the heap).
template<typename T>
auto secureClear(T& obj) noexcept
    -> std::enable_if_t<std::is_trivially_copyable_v<T>> {
    OPENSSL_cleanse(&obj, sizeof(T));
}

inline void secureClear(mpz_class& obj) noexcept {
    secureClearMpz(obj);
}

inline void secureClear(const mpz_class& obj) noexcept {
    secureClearMpz(const_cast<mpz_class&>(obj));
}

template<typename T, typename... Rest>
void secureClear(T& first, Rest&... rest) noexcept {
    secureClear(first);
    (secureClear(rest), ...);
}

template<typename T, size_t N>
void secureClear(T (&arr)[N]) noexcept {
    static_assert(std::is_trivially_copyable_v<T>,
                  "secureClear array overload is only for trivially copyable types");
    OPENSSL_cleanse(arr, sizeof(arr));
}

inline void secureClearCiphertext(BayerGroth::Ciphertext& ct) noexcept {
    secureClear(ct.a);
    secureClear(ct.b);
}

#endif // CRYPTO_UTILS_H
