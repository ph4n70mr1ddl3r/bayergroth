#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <cstddef>
#include <cstring>
#include <gmp.h>
#include <gmpxx.h>
#include <openssl/crypto.h>
#include <stdexcept>
#include <type_traits>
#include <vector>

// Fills buffer[0, size) with CSPRNG bytes. size == 0 is a no-op (buffer may
// be null); a null buffer with size > 0 throws std::invalid_argument rather
// than silently leaving the caller's buffer unwritten. If a draw fails after
// partially filling the buffer (RAND_bytes and the /dev/urandom fallback both
// fail), buffer[0, size) is wiped before the exception propagates so no
// partial CSPRNG prefix survives in the caller's storage.
void getRandomBytesFromDevice(unsigned char *buffer, size_t size);

// Returns a freshly-filled vector containing `size` random bytes (an empty
// vector for size == 0). If the draw fails, the partially filled storage is
// wiped before the exception propagates (the vector overload delegates to the
// buffer overload above).
[[nodiscard]] std::vector<unsigned char> getRandomBytesFromDevice(size_t size);

// Wipes buffer[0, size). size == 0 is a no-op (buffer may be null); a
// null buffer with size > 0 throws std::invalid_argument rather than
// silently leaving the caller's secret bytes in memory while reporting
// them cleared -- the same contract as getRandomBytesFromDevice above.
void secureClearBytes(unsigned char *buffer, size_t size);

// Wipes every allocated limb of `val` (including limbs above a shrunk or
// moved-from size), resets it to 0, and is noexcept.
void secureClearMpz(mpz_class &val) noexcept;

// Clears single values / arrays of trivially copyable types in place.
// Deliberately NOT a catch-all: blindly OPENSSL_cleanse'ing arbitrary
// structs (as this helper used to do) would corrupt class types. mpz_class
// gets its own overload below (its limbs live on the heap).
// NOTE: there is intentionally no const overload -- clearing through a
// const_cast would silently mutate the caller's const object.
// Overloads selected by name + SFINAE: the template `secureClearImpl(T&)` is
// disabled for non-trivially-copyable types, while the inline
// `void secureClearImpl(mpz_class&)` handles mpz_class specifically.
template<typename T>
auto secureClearImpl(T &obj) noexcept -> std::enable_if_t<std::is_trivially_copyable_v<T>>
{
    OPENSSL_cleanse(&obj, sizeof(T));
}

inline void secureClearImpl(mpz_class &obj) noexcept
{
    secureClearMpz(obj);
}

template<typename T>
void secureClearOne(T &obj) noexcept
{
    // Every argument (not just the first) is checked for constness at
    // compile time, so clearing through a const reference fails loudly.
    static_assert(!std::is_const_v<std::remove_reference_t<T>>,
                  "secureClear requires non-const arguments");
    secureClearImpl(obj);
}

template<typename T>
auto secureClear(T &obj) noexcept -> std::enable_if_t<std::is_trivially_copyable_v<T>>
{
    static_assert(!std::is_const_v<std::remove_reference_t<T>>,
                  "secureClear requires non-const arguments");
    secureClearImpl(obj);
}

inline void secureClear(mpz_class &obj) noexcept
{
    secureClearImpl(obj);
}

// Variadic form: participates only when there is at least one Rest argument
// (i.e. two or more arguments total). A single argument goes to the
// single-arg overloads above; without this constraint the empty-pack
// instantiation would also match a single trivially-copyable argument and
// make overload resolution ambiguous.
template<typename T, typename... Rest>
auto secureClear(T &first, Rest &...rest) noexcept -> std::enable_if_t<(sizeof...(Rest) > 0)>
{
    secureClearOne(first);
    (secureClearOne(rest), ...);
}

// Scope guards that securely clear the watched value on destruction, on
// every exit path (including throws). Construct one immediately after the
// secret is drawn/computed and inherited from -- "guard from birth" -- so
// a throw part-way through a multi-step derivation cannot leave a partial
// secret in freed heap memory. Replaces the per-site local guard structs
// that used to be duplicated across the two protocol .cpp files.
//
// The guarded object must outlive the guard; declare + guard before any
// operation that may throw. secureClearMpz is noexcept, so the destructor
// is safe in noexcept contexts. For std::vector<unsigned char> the wipe
// uses OPENSSL_cleanse directly (secureClearBytes would throw on a null
// buffer with nonzero size, which cannot happen for a live vector, but
// the guard must stay noexcept regardless).
class ScopedSecureClear {
  public:
    explicit ScopedSecureClear(mpz_class &value) noexcept : target_(value)
    {}
    ScopedSecureClear(const ScopedSecureClear &) = delete;
    ScopedSecureClear &operator=(const ScopedSecureClear &) = delete;
    ~ScopedSecureClear() noexcept
    {
        secureClearMpz(target_);
    }

  private:
    mpz_class &target_;
};

class ScopedSecureClearBytes {
  public:
    explicit ScopedSecureClearBytes(std::vector<unsigned char> &buffer) noexcept : buffer_(buffer)
    {}
    ScopedSecureClearBytes(const ScopedSecureClearBytes &) = delete;
    ScopedSecureClearBytes &operator=(const ScopedSecureClearBytes &) = delete;
    ~ScopedSecureClearBytes() noexcept
    {
        // Wipe all allocated memory including excess capacity.
        // Even if the vector was cleared (empty) the capacity may still hold
        // leftover secret bytes, so we cleanse whenever capacity is allocated.
        if (buffer_.capacity() > 0 && buffer_.data() != nullptr) {
            OPENSSL_cleanse(buffer_.data(),
                            static_cast<size_t>(buffer_.capacity() * sizeof(unsigned char)));
        }
    }

  private:
    std::vector<unsigned char> &buffer_;
};

class ScopedSecureClearPermutation {
  public:
    explicit ScopedSecureClearPermutation(std::vector<size_t> &permutation) noexcept
        : permutation_(permutation)
    {}
    ScopedSecureClearPermutation(const ScopedSecureClearPermutation &) = delete;
    ScopedSecureClearPermutation &operator=(const ScopedSecureClearPermutation &) = delete;
    ~ScopedSecureClearPermutation() noexcept
    {
        // A secret permutation (or its inverse) must not be left behind in
        // freed heap storage on any exit path, including exceptions.
        // Wipe capacity to cover any reserved-but-unused elements.
        if (permutation_.capacity() > 0 && permutation_.data() != nullptr) {
            OPENSSL_cleanse(permutation_.data(),
                            static_cast<size_t>(permutation_.capacity() * sizeof(size_t)));
        }
        permutation_.clear();
    }

  private:
    std::vector<size_t> &permutation_;
};

class ScopedSecureClearVector {
  public:
    explicit ScopedSecureClearVector(std::vector<mpz_class> &values) noexcept : values_(values)
    {}
    ScopedSecureClearVector(const ScopedSecureClearVector &) = delete;
    ScopedSecureClearVector &operator=(const ScopedSecureClearVector &) = delete;
    ~ScopedSecureClearVector() noexcept
    {
        for (auto &value : values_) {
            secureClearMpz(value);
        }
    }

  private:
    std::vector<mpz_class> &values_;
};

class ScopedSecureClearMatrix {
  public:
    explicit ScopedSecureClearMatrix(std::vector<std::vector<mpz_class>> &matrix) noexcept
        : matrix_(matrix)
    {}
    ScopedSecureClearMatrix(const ScopedSecureClearMatrix &) = delete;
    ScopedSecureClearMatrix &operator=(const ScopedSecureClearMatrix &) = delete;
    ~ScopedSecureClearMatrix() noexcept
    {
        for (auto &row : matrix_) {
            for (auto &value : row) {
                secureClearMpz(value);
            }
        }
    }

  private:
    std::vector<std::vector<mpz_class>> &matrix_;
};

#endif // CRYPTO_UTILS_H
