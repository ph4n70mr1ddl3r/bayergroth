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
// gets its own overload below (its limbs live on the heap).
// NOTE: there is intentionally no const overload -- clearing through a
// const_cast would silently mutate the caller's const object.
template<typename T>
auto secureClear(T& obj) noexcept
    -> std::enable_if_t<std::is_trivially_copyable_v<T>> {
    OPENSSL_cleanse(&obj, sizeof(T));
}

inline void secureClear(mpz_class& obj) noexcept {
    secureClearMpz(obj);
}

template<typename T, typename... Rest>
void secureClear(T& first, Rest&... rest) noexcept {
    // Catch const arguments at compile time: secureClear must not silently
    // do nothing (or recurse) on a const object.
    static_assert(!std::is_const_v<std::remove_reference_t<T>>,
                  "secureClear requires non-const arguments");
    secureClear(first);
    (secureClear(rest), ...);
}

#endif // CRYPTO_UTILS_H
