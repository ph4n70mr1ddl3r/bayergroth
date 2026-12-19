#include "crypto_utils.h"
#include <cstddef>
#include <cstdio>
#include <limits>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace {
[[noreturn]] void wipeAndThrow(unsigned char *buffer, size_t size, const char *message)
{
    OPENSSL_cleanse(buffer, size);
    throw std::runtime_error(message);
}
} // namespace

void getRandomBytesFromDevice(unsigned char *buffer, size_t size)
{
    if (size == 0)
        return;
    // A null buffer with a non-zero size can never be filled. Returning
    // silently would tell the caller it now holds size random bytes when
    // nothing was written, so fail loudly like the other argument checks
    // (getSecureRandom/modInv) instead.
    if (!buffer) {
        throw std::invalid_argument("Random byte buffer must not be null when size is non-zero");
    }

    // RAND_bytes takes an int length; fill in bounded chunks so a huge
    // request cannot overflow it.
    size_t remaining = size;
    unsigned char *ptr = buffer;
    while (remaining > 0) {
        const int chunk =
            static_cast<int>(remaining > static_cast<size_t>(std::numeric_limits<int>::max())
                                 ? static_cast<size_t>(std::numeric_limits<int>::max())
                                 : remaining);
        if (RAND_bytes(ptr, chunk) != 1) {
            break;
        }
        ptr += chunk;
        remaining -= static_cast<size_t>(chunk);
    }
    if (remaining == 0)
        return;

    // Fallback: read any still-missing tail from /dev/urandom. fread() may
    // return short reads, so loop until the buffer is full.
    // On any failure below, scrub the whole requested buffer (not just the
    // prefix known to be written): the failed RAND_bytes call may itself have
    // modified bytes, and the caller must not retain a partial random draw
    // after an exception.
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) {
        wipeAndThrow(buffer, size, "Failed to open /dev/urandom and OpenSSL RAND_bytes failed");
    }
    size_t got = 0;
    while (got < remaining) {
        const size_t n = fread(ptr + got, 1, remaining - got, f);
        if (n == 0) {
            fclose(f);
            wipeAndThrow(buffer, size, "Failed to read sufficient random bytes from /dev/urandom");
        }
        got += n;
    }
    fclose(f);
}

std::vector<unsigned char> getRandomBytesFromDevice(size_t size)
{
    std::vector<unsigned char> buffer(size);
    // The buffer overload wipes its target before throwing on failure, so a
    // partial draw cannot survive in the vector's storage either.
    getRandomBytesFromDevice(buffer.data(), size);
    return buffer;
}

void secureClearBytes(unsigned char *buffer, size_t size)
{
    if (size == 0)
        return;
    // A null buffer with a non-zero size holds no bytes to wipe. Returning
    // silently would tell the caller its secret material was cleared when
    // nothing was written, so fail loudly like getRandomBytesFromDevice
    // instead. (This drops the old noexcept: there is no way to report
    // the misuse through a void return.)
    if (!buffer) {
        throw std::invalid_argument("Clear byte buffer must not be null when size is non-zero");
    }
    OPENSSL_cleanse(buffer, size);
}

void secureClearMpz(mpz_class &val) noexcept
{
    mpz_ptr mpz = val.get_mpz_t();
    // Wipe every allocated limb, not just the mpz_size() limbs in use.
    // Assigning a smaller value (or 0) only shrinks _mp_size: GMP keeps the
    // limb allocation, so limbs above the current size still hold whatever
    // secret the value previously held, and cleansing only the in-use
    // prefix (or nothing at all for a zero value) leaves that residue in
    // the heap buffer behind. _mp_alloc is the allocation size recorded in
    // the (binary-compatible, header-exposed) __mpz_struct; it is 0 exactly
    // when the value owns no limbs (e.g. a default-constructed 0, whose
    // _mp_d may point at shared storage that must not be written).
    const mp_size_t alloc = mpz->_mp_alloc;
    if (alloc > 0 && mpz->_mp_d != nullptr) {
        mp_limb_t *limbs = mpz_limbs_write(mpz, alloc);
        if (limbs) {
            OPENSSL_cleanse(limbs, static_cast<size_t>(alloc) * sizeof(mp_limb_t));
            // Finish with size 0 (the canonical value zero) rather than
            // alloc: declaring alloc zero limbs would publish a
            // non-normalized value to GMP until the set_ui below. The
            // allocation (now all zeroes) is kept for GMP to reuse/free.
            mpz_limbs_finish(mpz, 0);
            return;
        }
    }
    mpz_set_ui(mpz, 0);
}
