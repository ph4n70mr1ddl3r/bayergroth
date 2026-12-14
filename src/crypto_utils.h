#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <vector>
#include <cstddef>
#include <cstring>
#include <type_traits>
#include <openssl/crypto.h>
#include <gmpxx.h>
#include <gmp.h>

// Fills buffer[0, size) with CSPRNG bytes. size == 0 is a no-op (buffer may
// be null); a null buffer with size > 0 throws std::invalid_argument rather
// than silently leaving the caller's buffer unwritten.
void getRandomBytesFromDevice(unsigned char* buffer, size_t size);

[[nodiscard]] std::vector<unsigned char> getRandomBytesFromDevice(size_t size);

// Wipes buffer[0, size). size == 0 is a no-op (buffer may be null); a
// null buffer with size > 0 throws std::invalid_argument rather than
// silently leaving the caller's secret bytes in memory while reporting
// them cleared -- the same contract as getRandomBytesFromDevice above.
void secureClearBytes(unsigned char* buffer, size_t size);

void secureClearMpz(mpz_class& val) noexcept;

// Clears single values / arrays of trivially copyable types in place.
// Deliberately NOT a catch-all: blindly OPENSSL_cleanse'ing arbitrary
// structs (as this helper used to do) would corrupt class types. mpz_class
// gets its own overload below (its limbs live on the heap).
// NOTE: there is intentionally no const overload -- clearing through a
// const_cast would silently mutate the caller's const object.
template <typename T>
auto secureClearImpl(T& obj) noexcept
    -> std::enable_if_t<std::is_trivially_copyable_v<T>> {
    OPENSSL_cleanse(&obj, sizeof(T));
}

inline void secureClearImpl(mpz_class& obj) noexcept {
    secureClearMpz(obj);
}

template <typename T>
void secureClearOne(T& obj) noexcept {
    // Every argument (not just the first) is checked for constness at
    // compile time, so clearing through a const reference fails loudly.
    static_assert(!std::is_const_v<std::remove_reference_t<T>>,
                  "secureClear requires non-const arguments");
    secureClearImpl(obj);
}

template <typename T>
auto secureClear(T& obj) noexcept
    -> std::enable_if_t<std::is_trivially_copyable_v<T>> {
    static_assert(!std::is_const_v<std::remove_reference_t<T>>,
                  "secureClear requires non-const arguments");
    secureClearImpl(obj);
}

inline void secureClear(mpz_class& obj) noexcept {
    secureClearImpl(obj);
}

template <typename T, typename... Rest>
void secureClear(T& first, Rest&... rest) noexcept {
    secureClearOne(first);
    (secureClearOne(rest), ...);
}

#endif // CRYPTO_UTILS_H
