#include "crypto_utils.h"
#include <stdexcept>
#include <limits>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <cstdio>
#include <cstddef>

void getRandomBytesFromDevice(unsigned char* buffer, size_t size) {
    if (size == 0) return;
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
    unsigned char* ptr = buffer;
    while (remaining > 0) {
        const int chunk = static_cast<int>(
            remaining > static_cast<size_t>(std::numeric_limits<int>::max())
                ? static_cast<size_t>(std::numeric_limits<int>::max())
                : remaining);
        if (RAND_bytes(ptr, chunk) != 1) {
            break;
        }
        ptr += chunk;
        remaining -= static_cast<size_t>(chunk);
    }
    if (remaining == 0) return;

    // Fallback: read any still-missing tail from /dev/urandom. fread() may
    // return short reads, so loop until the buffer is full.
    FILE* f = fopen("/dev/urandom", "rb");
    if (!f) {
        throw std::runtime_error("Failed to open /dev/urandom and OpenSSL RAND_bytes failed");
    }
    size_t got = 0;
    while (got < remaining) {
        const size_t n = fread(ptr + got, 1, remaining - got, f);
        if (n == 0) {
            fclose(f);
            throw std::runtime_error("Failed to read sufficient random bytes from /dev/urandom");
        }
        got += n;
    }
    fclose(f);
}

std::vector<unsigned char> getRandomBytesFromDevice(size_t size) {
    std::vector<unsigned char> buffer(size);
    getRandomBytesFromDevice(buffer.data(), size);
    return buffer;
}

void secureClearBytes(unsigned char* buffer, size_t size) {
    if (size == 0) return;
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

void secureClearMpz(mpz_class& val) noexcept {
    mpz_ptr mpz = val.get_mpz_t();
    const size_t size = mpz_size(mpz);
    if (size > 0 && mpz_cmp_ui(mpz, 0) != 0) {
        mp_limb_t* limbs = mpz_limbs_write(mpz, size);
        if (limbs) {
            OPENSSL_cleanse(limbs, size * sizeof(mp_limb_t));
            mpz_limbs_finish(mpz, size);
        }
    }
    mpz_set_ui(mpz, 0);
}
