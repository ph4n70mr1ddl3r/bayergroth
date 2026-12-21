#include "bayer_groth_shuffle.h"
#include "crypto_utils.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <numeric>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdexcept>
#include <string>
#include <utility>

// GMP >= 6.2.1 required: secureClearMpz() relies on mpz_limbs_write() and direct
// __mpz_struct access for full-limb wiping. Compilation fails on older versions.

namespace BayerGroth {

namespace {

static const mpz_class ZERO(0);
static const mpz_class ONE(1);
static const mpz_class TWO(2);
// Constants for key generation and validation.
// All constants are declared at namespace scope for visibility in tests and documentation.
// They are in the anonymous namespace to avoid ODR violations.

// Domain-separated protocol identifier for Fiat-Shamir transcript hashing.
// The "v1" suffix ensures protocol changes are cryptographically distinct from the v0 variant,
// so cross-implementation compatibility is unambiguous and verifiable.
static constexpr char PROTOCOL_ID[] = "BayerGroth2012-Shuffle-v1";

// Number of Miller-Rabin iterations for safe-prime validation (100 rounds = strong guarantee).
static constexpr int PRIME_ITERATIONS = 100;
// Fewer iterations during key generation (40 rounds = sufficient for generating candidates).
static constexpr int KEYGEN_PRIME_ITERATIONS = 40;

// Minimum size for any externally supplied public key. The constructor
// enforces 256..4096 bits for generated keys, but isValidPublicKey() is the
// only check on keys handed to encrypt/decrypt/reEncrypt/shuffle/verify, and
// it previously accepted structurally valid safe-prime keys of any size --
// down to toy groups whose discrete logarithms are trivial to solve. This
// is a floor, not an exact size: larger generated keys remain usable.
static constexpr size_t MIN_PUBLIC_KEY_BITS = 256;
// Upper bound for externally supplied public keys: validation costs depend on
// the key size, and without a cap an attacker could hand verify() a
// multi-megabit "prime" and force minutes of Miller-Rabin/exponentiation
// work per call. 16384 bits is far above the 4096-bit generation maximum, so
// no honestly generated key is affected; the cap only bounds the cost of
// validating adversarial input.
static constexpr size_t MAX_PUBLIC_KEY_BITS = 16384;
// Maximum number of ciphertexts in a single shuffle: bounds memory/time on adversarial input.
static constexpr size_t MAX_SHUFFLE_SIZE = 1000;
// Maximum prime-generation attempts to avoid infinite loop on improbable failures.
static constexpr int MAX_PRIME_ATTEMPTS = 10000;
// Maximum generator-search attempts (each draw is unbiased and in the subgroup).
static constexpr int MAX_GENERATOR_ATTEMPTS = 1000;

// Domain-separated protocol identifier for Fiat-Shamir transcript hashing.
// Fixed string ensures cross-implementation compatibility and unambiguous
// challenge computation across different code versions. The value "v1" is
// part of the domain separation so that protocol changes are cryptographically
// distinct from the v0 variant.
static constexpr char PROTOCOL_ID[] = "BayerGroth2012-Shuffle-v1";

// Number of output bytes used as the Fiat-Shamir challenge: SHA-512 produces a
// 64-byte digest, which is then reduced mod q. This matches the transcript layout
// pinned by the known-answer tests.
static constexpr unsigned int TRUNCATED_HASH_LEN = 64;

// Minimum number of bytes drawn for getSecureRandom(): small limits still
// draw from a few bytes so rejection probability stays negligible.
static constexpr size_t MIN_RANDOM_BYTES = 4;

// Fixed 8-byte big-endian length framing for the Fiat-Shamir transcript.
// Using sizeof(size_t) would make the challenge platform-dependent (4-byte
// framing on 32-bit, 8-byte on 64-bit), breaking cross-platform verification.
static void digestSizeT(EVP_MD_CTX *ctx, size_t value)
{
    unsigned char bytes[8];
    constexpr size_t byte_count = 8;
    // Widen to uint64_t before shifting. Shifting the size_t itself by
    // 56..32 (as this used to) is undefined behaviour on a platform where
    // size_t is 32 bits -- the shift count must be smaller than the width
    // of the promoted left operand -- and a 32-bit build that masks shift
    // counts to 5 bits would duplicate the low word into the high four
    // framing bytes instead of zero-extending, silently changing every
    // framed value and breaking cross-platform challenges. Extracting
    // bytes from a uint64_t is defined at every width and zero-extends a
    // 32-bit size_t, which is exactly the fixed framing intended above.
    static_assert(sizeof(size_t) <= sizeof(uint64_t),
                  "8-byte framing cannot represent a size_t wider than 64 bits");
    uint64_t wide = static_cast<uint64_t>(value);
    for (size_t i = 0; i < byte_count; ++i) {
        bytes[byte_count - 1 - i] = static_cast<unsigned char>(wide & 0xFF);
        wide >>= 8;
    }
    if (EVP_DigestUpdate(ctx, bytes, byte_count) != 1) {
        throw std::runtime_error("Failed to update EVP digest with framed size");
    }
}

static bool isValidElement(const mpz_class &val, const mpz_class &mod) noexcept
{
    return val > ZERO && val < mod;
}

// Membership in the order-q subgroup generated by g and h. For a safe prime
// p = 2q+1 the multiplicative group mod p is cyclic of order 2q, so the
// subgroup of order q is exactly the quadratic residues {x : x^q == 1 mod p}
// (x^q == (x|p) mod p by Euler's criterion). Range checks alone ([1,p))
// admit the order-2 coset (-1 mod p), whose elements leak secret-key parity
// into decryption results and can cancel spuriously in product checks.
// Ciphertext b components are deliberately NOT subgroup-checked:
// b = m * h^r inherits the message's coset, and messages span all of [1,p).
//
// Precondition: pk has passed isValidPublicKey() (safe prime p = 2q+1).
// Every caller validates first, and the Jacobi symbol below is only an exact
// membership test under that precondition, so keep the ordering.
//
// The Jacobi symbol costs O(log p) reciprocity steps instead of a full
// log q-bit exponentiation, which matters at the n=1000 verification cap
// (2n^2 entry checks); it is exactly equivalent here, not an approximation.
static bool isSubgroupElement(const mpz_class &val, const PublicKey &pk) noexcept
{
    if (!isValidElement(val, pk.p))
        return false;
    return mpz_jacobi(val.get_mpz_t(), pk.p.get_mpz_t()) == 1;
}

static size_t serializedMpzSize(const mpz_class &v) noexcept
{
    // mpz_sizeinbase(0, 2) == 1, but zero's magnitude serializes to zero
    // bytes (mpz_export writes nothing for it); special-case it like
    // hashMpzToDigest does, or every zero component is overcounted by a byte.
    return v == ZERO ? 0 : (mpz_sizeinbase(v.get_mpz_t(), 2) + 7) / 8;
}

struct EvpMdCtx {
    EVP_MD_CTX *ctx;
    EvpMdCtx() : ctx(EVP_MD_CTX_new())
    {
        if (!ctx)
            throw std::runtime_error("Failed to create EVP_MD_CTX");
    }
    ~EvpMdCtx()
    {
        if (ctx)
            EVP_MD_CTX_free(ctx);
    }
    EvpMdCtx(const EvpMdCtx &) = delete;
    EvpMdCtx &operator=(const EvpMdCtx &) = delete;
    EVP_MD_CTX *get() noexcept
    {
        return ctx;
    }
};

struct GmpRandState {
    gmp_randstate_t state;
    GmpRandState()
    {
        gmp_randinit_default(state);
    }
    ~GmpRandState()
    {
        gmp_randclear(state);
    }
    GmpRandState(const GmpRandState &) = delete;
    GmpRandState &operator=(const GmpRandState &) = delete;
};

} // anonymous namespace

BayerGrothShuffle::BayerGrothShuffle(int securityParam_) : securityParam(securityParam_)
{
    if (securityParam_ < 256 || securityParam_ > 4096) {
        throw std::invalid_argument("Security parameter must be between 256 and 4096 bits");
    }
    // No member RNG to seed: all randomness comes from getSecureRandom()
    // (OpenSSL RAND_bytes / /dev/urandom). Permutations are drawn through
    // generatePermutation() with a caller-supplied mt19937_64; callers for
    // whom the permutation is secret (the card protocol) must seed that RNG
    // from the CSPRNG, as TwoPlayerCardShuffle does before every shuffle.
}

BayerGrothShuffle::~BayerGrothShuffle() noexcept = default;

// mpz_class's move operations (GMP >= 6) are real steals: the move
// constructor copies the __mpz_struct and re-initializes the source to a
// clean zero, and move-assignment swaps. So the std::move below does not
// deep-copy sk, and the secureClearMpz(other.sk) calls are belt-and-braces
// (they wipe any limbs the moved-from value still allocates). Both moves
// stay honestly noexcept: neither allocates.
KeyPair::KeyPair(KeyPair &&other) noexcept : pk(std::move(other.pk)), sk(std::move(other.sk))
{
    secureClearMpz(other.sk);
}

KeyPair &KeyPair::operator=(KeyPair &&other) noexcept
{
    if (this != &other) {
        secureClearMpz(sk);
        pk = std::move(other.pk);
        sk = std::move(other.sk);
        secureClearMpz(other.sk);
    }
    return *this;
}

KeyPair::~KeyPair()
{
    secureClearMpz(sk);
}

void BayerGrothShuffle::hashMpzToDigest(void *ctx_void, const mpz_class &value)
{
    EVP_MD_CTX *ctx = static_cast<EVP_MD_CTX *>(ctx_void);
    // A bare concatenation of big-endian magnitudes is not injective:
    // [0x0102, 0x03] and [0x01, 0x0203] produce the same bytes, and
    // mpz_export drops the sign so -5 and 5 would collide. Commit to the
    // sign and length of every value so the transcript is unambiguous.
    const bool negative = value < ZERO;
    const size_t size = serializedMpzSize(value);

    digestSizeT(ctx, negative ? 1 : 0);
    digestSizeT(ctx, size);

    if (size == 0) {
        return;
    }

    // Stack buffer for the common case (values below 2^1024); the challenge
    // transcript hashes O(n^2) values, so avoid a heap allocation per value.
    unsigned char stack_bytes[128];
    std::vector<unsigned char> heap_bytes;
    unsigned char *bytes = stack_bytes;
    if (size > sizeof(stack_bytes)) {
        heap_bytes.resize(size);
        bytes = heap_bytes.data();
    }
    size_t exported = 0;
    // Explicit big-endian byte order, not native endianness (0): native
    // order makes the Fiat-Shamir transcript hash different bytes on
    // big-endian hosts, breaking cross-platform verification. With 1-byte
    // words and order=1, bytes are emitted most-significant first; the
    // endian argument only selects byte order inside a multi-byte word, so
    // it must match the big-endian choice here for clarity and safety if the
    // word size ever changes. The pinned known-answer vectors use this
    // big-endian magnitude layout.
    mpz_export(bytes, &exported, 1, 1, 1, 0, value.get_mpz_t());
    // size > 0 here (zero returned early above), so a successful export must
    // produce exactly `size` bytes; reject anything else rather than hashing
    // a short or partial magnitude.
    if (exported != size) {
        OPENSSL_cleanse(bytes, size);
        throw std::runtime_error("mpz_export wrote unexpected byte count");
    }
    const bool ok = exported == 0 || EVP_DigestUpdate(ctx, bytes, exported) == 1;
    OPENSSL_cleanse(bytes, size);
    if (!ok) {
        throw std::runtime_error("Failed to update EVP digest after mpz_export");
    }
}

bool BayerGrothShuffle::isSafePrime(const mpz_class &p, const mpz_class &q) noexcept(false)
{
    if (q <= ONE)
        return false;
    mpz_class two_q_plus_one;
    mpz_mul_ui(two_q_plus_one.get_mpz_t(), q.get_mpz_t(), 2);
    mpz_add_ui(two_q_plus_one.get_mpz_t(), two_q_plus_one.get_mpz_t(), 1);
    if (p != two_q_plus_one) {
        secureClearMpz(two_q_plus_one);
        return false;
    }
    bool q_prime = mpz_probab_prime_p(q.get_mpz_t(), PRIME_ITERATIONS) != 0;
    bool p_prime = mpz_probab_prime_p(p.get_mpz_t(), PRIME_ITERATIONS) != 0;
    secureClearMpz(two_q_plus_one);
    return q_prime && p_prime;
}

bool BayerGrothShuffle::isValidPublicKey(const PublicKey &pk) noexcept(false)
{
    if (pk.p <= 0 || pk.q <= 0 || pk.g <= 0 || pk.h <= 0)
        return false;
    const size_t p_bits = mpz_sizeinbase(pk.p.get_mpz_t(), 2);
    if (p_bits < MIN_PUBLIC_KEY_BITS || p_bits > MAX_PUBLIC_KEY_BITS)
        return false;
    if (pk.g <= ONE || pk.g >= pk.p)
        return false;
    if (pk.h <= ONE || pk.h >= pk.p)
        return false;
    if (pk.g == pk.h)
        return false;

    mpz_class p_minus_one;
    mpz_sub_ui(p_minus_one.get_mpz_t(), pk.p.get_mpz_t(), 1);
    mpz_class p_minus_one_div_q;
    mpz_tdiv_q(p_minus_one_div_q.get_mpz_t(), p_minus_one.get_mpz_t(), pk.q.get_mpz_t());
    if (mpz_cmp_ui(p_minus_one_div_q.get_mpz_t(), 2) != 0) {
        secureClearMpz(p_minus_one);
        secureClearMpz(p_minus_one_div_q);
        return false;
    }
    secureClearMpz(p_minus_one_div_q);

    mpz_class g_q;
    mpz_powm(g_q.get_mpz_t(), pk.g.get_mpz_t(), pk.q.get_mpz_t(), pk.p.get_mpz_t());
    if (g_q != ONE) {
        secureClearMpz(p_minus_one);
        secureClearMpz(g_q);
        return false;
    }
    secureClearMpz(g_q);

    mpz_class h_q;
    mpz_powm(h_q.get_mpz_t(), pk.h.get_mpz_t(), pk.q.get_mpz_t(), pk.p.get_mpz_t());
    if (h_q != ONE) {
        secureClearMpz(p_minus_one);
        secureClearMpz(h_q);
        return false;
    }
    secureClearMpz(h_q);

    // isSafePrime() enforces that both q and p = 2q + 1 are prime
    // (Miller-Rabin, 100 rounds).  For generated keys q already comes
    // from mpz_nextprime, so this is redundant but kept for consistency
    // and for externally-supplied keys where q primality was not
    // previously verified.  The g^q == h^q == 1 checks above are still
    // required regardless.
    if (!isSafePrime(pk.p, pk.q))
        return false;

    secureClearMpz(p_minus_one);

    return true;
}

bool BayerGrothShuffle::isValidPublicKeyCached(const PublicKey &pk) const noexcept
{
    // Public keys are public values, so ordinary equality (not a
    // constant-time compare) is fine for the cache lookup.
    if (hasValidatedKey && validatedKey.p == pk.p && validatedKey.q == pk.q &&
        validatedKey.g == pk.g && validatedKey.h == pk.h) {
        return true;
    }
    // isValidPublicKey() allocates (mpz_class temporaries) under a noexcept
    // contract, so an allocation failure there would terminate instead of
    // failing closed; verify() calls this outside its try blocks and is
    // noexcept itself. Catch here so both verify() (returns false) and the
    // throwing entry points fail closed on OOM.
    bool valid = false;
    try {
        valid = isValidPublicKey(pk);
    } catch (...) {
        return false;
    }
    if (!valid) {
        return false;
    }
    // Caching is an optimisation only: if the copy cannot be stored (e.g.
    // bad_alloc), the key is still valid -- just skip the cache. This
    // function is noexcept and verify() calls it outside its try blocks,
    // so the assignment must never throw through.
    try {
        validatedKey = pk;
        hasValidatedKey = true;
    } catch (...) {
        hasValidatedKey = false;
    }
    return true;
}

mpz_class BayerGrothShuffle::getSecureRandom(const mpz_class &limit)
{
    // The draw range [0, limit) is empty for limit <= 0, so there is no
    // value to return: fail loudly (like modInv/modDiv) instead of handing
    // back a deterministic 0 dressed up as secure randomness. A caller
    // with a miscomputed limit would otherwise silently use constant
    // randomness, and getRandomExponent's redraw-on-zero loop would spin
    // forever. limit == 1 is valid and has the single value 0.
    //
    // Zero is a valid return value only for limit == 1 (the single value in
    // the range [0, 1)). For limit > 1 the function returns a uniform draw
    // from [1, limit-1] (i.e. [1, limit) after the initial check maps
    // limit <= 0 to an exception and limit == 1 to the single value 0).
    if (limit <= ZERO) {
        throw std::invalid_argument("Random limit must be positive");
    }
    if (limit == ONE) {
        return ZERO;
    }

    size_t limit_bits = mpz_sizeinbase(limit.get_mpz_t(), 2);
    size_t byte_count = (limit_bits + 7) / 8;
    // Small floor so tiny limits still draw from a few bytes (keeps rejection
    // probability negligible) without forcing 32 bytes for e.g. limit=3.
    if (byte_count < MIN_RANDOM_BYTES)
        byte_count = MIN_RANDOM_BYTES;

    // Compute 256^byte_count = the size of the random range [0, 256^byte_count)
    mpz_class range_pow;
    mpz_ui_pow_ui(range_pow.get_mpz_t(), 256, byte_count);

    // max_valid_plus_one is the largest multiple of limit that fits in
    // [0, 256^byte_count). Rejecting draws >= that boundary (and then taking
    // result % limit) makes the result exactly uniform over [0, limit).
    mpz_class max_valid_plus_one = (range_pow / limit) * limit;

    while (true) {
        // Guard the raw draw and its imported value from birth: if
        // mpz_import (or a later operation) throws, neither the raw entropy
        // nor the wider-range integer may survive in freed heap memory.
        std::vector<unsigned char> random_bytes = getRandomBytesFromDevice(byte_count);
        const ScopedSecureClearBytes bytes_guard(random_bytes);

        mpz_class result_mpz;
        const ScopedSecureClear result_mpz_guard(result_mpz);
        mpz_import(result_mpz.get_mpz_t(), byte_count, 1, 1, 0, 0, random_bytes.data());

        if (result_mpz < max_valid_plus_one) {
            // Both guards wipe the raw draw as the final return value is
            // produced: the raw draw is uniform over a wider range than the
            // returned value and must not outlive this call.
            return result_mpz % limit;
        }
    }
}

mpz_class BayerGrothShuffle::generateRandomNumber(const mpz_class &limit) noexcept(false)
{
    return getSecureRandom(limit);
}

mpz_class BayerGrothShuffle::getRandomExponent(const mpz_class &q)
{
    // Rejection-sample instead of remapping 0 to 1, which would double the
    // probability of the exponent 1.
    // Requires q > 1: if q == 1, getSecureRandom(1) returns 0 and this loop
    // would spin forever. q == 1 means p = 3, which is rejected by the
    // 256-bit minimum key size, so this is an edge case that cannot occur
    // with valid keys.
    mpz_class r{0};
    while (r == ZERO) {
        r = getSecureRandom(q);
    }
    return r;
}

std::vector<size_t> BayerGrothShuffle::generatePermutation(size_t n,
                                                           std::mt19937_64 &rng) noexcept(false)
{
    if (n > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("Permutation size exceeds INT_MAX");
    }
    if (n == 0) {
        return {};
    }
    std::vector<size_t> perm(n);
    std::iota(perm.begin(), perm.end(), 0);
    std::shuffle(perm.begin(), perm.end(), rng);
    return perm;
}

KeyPair BayerGrothShuffle::generateKeyPair()
{
    KeyPair keyPair;

    GmpRandState randState;

    // Guard from birth: seed material must be wiped on every exit path,
    // including a throw from mpz_import/gmp_randseed below.
    std::vector<unsigned char> seed_bytes(64);
    const ScopedSecureClearBytes seed_guard(seed_bytes);
    getRandomBytesFromDevice(seed_bytes.data(), seed_bytes.size());

    // Clear the seed immediately after seeding the randstate: the safe-prime
    // search below can run for a long time and should not keep seed material
    // resident. The randstate itself only drives public prime/generator
    // search (outputs are public); the secret key uses getSecureRandom.
    // The seed_guard below wipes seed_bytes on every exit path (including
    // a throw from mpz_import/gmp_randseed); the explicit secureClearBytes
    // + clear + shrink_to_fit provides defense-in-depth, ensuring the secret
    // is wiped before the vector's capacity is potentially reduced.
    {
        mpz_class seed_mpz;
        const ScopedSecureClear seed_mpz_guard(seed_mpz);
        mpz_import(seed_mpz.get_mpz_t(), seed_bytes.size(), 1, 1, 0, 0, seed_bytes.data());
        gmp_randseed(randState.state, seed_mpz.get_mpz_t());
    }
    // scope guard wipes seed_bytes on destruction; explicit clear below
    // provides earlier wipe for defense-in-depth
    secureClearBytes(seed_bytes.data(), seed_bytes.size());
    seed_bytes.clear();
    seed_bytes.shrink_to_fit();

    size_t p_bits = static_cast<size_t>(securityParam);
    size_t q_bits = p_bits - 1;

    mpz_class p, q;

    int prime_attempts = 0;
    bool found_safe_prime = false;

    while (!found_safe_prime && prime_attempts < MAX_PRIME_ATTEMPTS) {
        mpz_urandomb(q.get_mpz_t(), randState.state, q_bits);
        // Force the top bit so q has exactly q_bits bits (and p exactly
        // p_bits); without it mpz_nextprime yields short primes and the
        // "securityParam-bit" promise in the docs/API does not hold.
        mpz_setbit(q.get_mpz_t(), q_bits - 1);
        mpz_setbit(q.get_mpz_t(), 0); // odd primes are what mpz_nextprime wants

        do {
            mpz_nextprime(q.get_mpz_t(), q.get_mpz_t());
        } while (mpz_probab_prime_p(q.get_mpz_t(), KEYGEN_PRIME_ITERATIONS) == 0);

        // mpz_nextprime can carry into q_bits+1 bits (interval straddling a
        // power of two), which would make p exceed securityParam bits.
        if (mpz_sizeinbase(q.get_mpz_t(), 2) != q_bits) {
            ++prime_attempts;
            continue;
        }

        mpz_mul_ui(p.get_mpz_t(), q.get_mpz_t(), 2);
        mpz_add_ui(p.get_mpz_t(), p.get_mpz_t(), 1);

        if (mpz_probab_prime_p(p.get_mpz_t(), KEYGEN_PRIME_ITERATIONS) != 0) {
            found_safe_prime = true;
            break;
        }

        ++prime_attempts;
    }

    if (!found_safe_prime) {
        throw std::runtime_error("Failed to generate safe prime");
    }

    // Pin the documented bit lengths: q has exactly q_bits bits, p exactly
    // p_bits bits (guards the nextprime carry case above).
    if (mpz_sizeinbase(q.get_mpz_t(), 2) != q_bits || mpz_sizeinbase(p.get_mpz_t(), 2) != p_bits) {
        throw std::runtime_error("Generated prime has unexpected bit length");
    }

    keyPair.pk.q = q;
    keyPair.pk.p = p;

    mpz_class g_candidate;
    mpz_class g_power;
    int attempts = 0;
    bool found_generator = false;

    // Draw the exponent uniformly from the integer interval [2, q+1]
    // (via the CSPRNG) and set g = exponent^2 mod p, which lands in the
    // order-q subgroup. The previous search rejection-sampled uniform
    // values from [0, 2^p_bits) with the GMP randstate (adding 2,
    // rejecting >= p and non-subgroup draws): correct but wasteful --
    // about half of all draws failed the subgroup test, each costing a
    // full exponentiation -- and routing public-parameter randomness
    // through a non-cryptographic PRNG seeded once. This construction
    // accepts on every draw: for e in [2, q+1], e^2 == 1 (mod p) would
    // require e == +/-1 (mod p), i.e. e == 1 or e == p-1 = 2q, both
    // outside the interval, and (e^2)^q == e^(p-1) == 1. Plain addition
    // (not a mod-q reduction) is what keeps e in [2, q+1] as documented:
    // reducing mod q would fold the top two draws onto 0 and 1, whose
    // squares the acceptance check must then reject and redraw.
    // (Squaring is two-to-one at exactly one boundary pair, e = q and
    // e = q+1 = p - q, a negligible 2/q weight on a single group
    // element.)
    while (attempts < MAX_GENERATOR_ATTEMPTS) {
        // Draw the generator exponent as guarded secret material from birth:
        // even though only e^2 mod p becomes public, the random draw itself
        // is wiped on every exit path (including a throw from getSecureRandom
        // on a later attempt or from the powms below).
        mpz_class exponent;
        const ScopedSecureClear exponent_guard(exponent);
        exponent = getSecureRandom(keyPair.pk.q);
        exponent += TWO;
        mpz_powm(g_candidate.get_mpz_t(), exponent.get_mpz_t(), TWO.get_mpz_t(),
                 keyPair.pk.p.get_mpz_t());

        mpz_powm(g_power.get_mpz_t(), g_candidate.get_mpz_t(), keyPair.pk.q.get_mpz_t(),
                 keyPair.pk.p.get_mpz_t());

        if (g_power == ONE && g_candidate > ONE) {
            found_generator = true;
            break;
        }
        ++attempts;
    }

    // Fallback only if the loop somehow exhausts its attempts: squaring 2
    // gives 4, and 4^q == 2^(p-1) == 1 (mod p) by Fermat for every prime p,
    // so this always succeeds for p > 3; the final isValidPublicKey() below
    // remains the backstop regardless.
    if (!found_generator) {
        mpz_powm(g_candidate.get_mpz_t(), TWO.get_mpz_t(), TWO.get_mpz_t(),
                 keyPair.pk.p.get_mpz_t());
        mpz_powm(g_power.get_mpz_t(), g_candidate.get_mpz_t(), keyPair.pk.q.get_mpz_t(),
                 keyPair.pk.p.get_mpz_t());
        if (g_power != ONE || g_candidate <= ONE) {
            secureClearMpz(g_candidate);
            secureClearMpz(g_power);
            throw std::runtime_error("Failed to find valid generator g");
        }
        found_generator = true;
    }

    keyPair.pk.g = g_candidate;
    secureClearMpz(g_candidate);
    secureClearMpz(g_power);

    // The secret key comes straight from the CSPRNG, not from the GMP
    // randstate seeded above (that state only drives the public prime and
    // generator search, whose outputs are public anyway).
    do {
        keyPair.sk = getSecureRandom(keyPair.pk.q);
    } while (keyPair.sk <= ONE);

    mpz_powm(keyPair.pk.h.get_mpz_t(), keyPair.pk.g.get_mpz_t(), keyPair.sk.get_mpz_t(),
             keyPair.pk.p.get_mpz_t());

    if (!isValidPublicKey(keyPair.pk)) {
        throw std::runtime_error("Generated invalid public key");
    }

    return keyPair;
}

Ciphertext BayerGrothShuffle::encrypt(const PublicKey &pk, const mpz_class &message)
{
    if (!isValidPublicKeyCached(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    if (message < ONE || message >= pk.p) {
        throw std::invalid_argument("Message must be in range [1, p)");
    }

    // r is the encryption randomness: guard it from the first draw so it
    // is wiped on every exit path, including a throw from the powms below
    // (ct.a/ct.b are public outputs and stay).
    mpz_class r;
    const ScopedSecureClear r_guard(r);
    r = getRandomExponent(pk.q);

    Ciphertext ct;
    mpz_powm(ct.a.get_mpz_t(), pk.g.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    mpz_powm(ct.b.get_mpz_t(), pk.h.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    ct.b = modMul(message, ct.b, pk.p);

    return ct;
}

Ciphertext BayerGrothShuffle::reEncrypt(const PublicKey &pk, const Ciphertext &ct,
                                        const mpz_class &r)
{
    if (!isValidPublicKeyCached(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    // a must lie in the order-q subgroup; b is range-checked only (see
    // isSubgroupElement).
    if (!isSubgroupElement(ct.a, pk) || !isValidElement(ct.b, pk.p)) {
        throw std::invalid_argument(
            "Ciphertext components must be in range [1, p) with a in the order-q subgroup");
    }
    if (r < ZERO || r >= pk.q) {
        throw std::invalid_argument("Re-encryption randomness must be in range [0, q)");
    }
    return reEncryptUnchecked(pk, ct, r);
}

Ciphertext BayerGrothShuffle::reEncryptUnchecked(const PublicKey &pk, const Ciphertext &ct,
                                                 const mpz_class &r)
{
    Ciphertext result;

    mpz_powm(result.a.get_mpz_t(), pk.g.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    mpz_powm(result.b.get_mpz_t(), pk.h.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());

    result.a = modMul(ct.a, result.a, pk.p);
    result.b = modMul(ct.b, result.b, pk.p);

    return result;
}

mpz_class BayerGrothShuffle::decrypt(const PublicKey &pk, const mpz_class &sk,
                                     const Ciphertext &ct) const
{
    if (!isValidPublicKeyCached(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    // a must lie in the order-q subgroup: an a from the order-2 coset would
    // scale the plaintext by (-1)^sk, leaking secret-key parity. b is
    // range-checked only (see isSubgroupElement).
    if (!isSubgroupElement(ct.a, pk) || !isValidElement(ct.b, pk.p)) {
        throw std::invalid_argument(
            "Ciphertext components must be in range [1, p) with a in the order-q subgroup");
    }
    if (sk <= ZERO || sk >= pk.q) {
        throw std::invalid_argument("Secret key must be in range [1, q)");
    }

    // a^sk and its inverse are secret-derived intermediates: guard a_sk
    // from birth and a_sk_inv right after its computation attempt, so
    // every exit path (including the throw below) wipes them. The
    // plaintext is returned to the caller, who owns their copy.
    mpz_class a_sk;
    const ScopedSecureClear a_sk_guard(a_sk);
    mpz_powm(a_sk.get_mpz_t(), ct.a.get_mpz_t(), sk.get_mpz_t(), pk.p.get_mpz_t());
    mpz_class a_sk_inv;
    const ScopedSecureClear a_sk_inv_guard(a_sk_inv);
    if (mpz_invert(a_sk_inv.get_mpz_t(), a_sk.get_mpz_t(), pk.p.get_mpz_t()) == 0) {
        throw std::runtime_error("Modular inverse does not exist");
    }
    return modMul(ct.b, a_sk_inv, pk.p);
}

bool BayerGrothShuffle::constantTimeEquals(const mpz_class &a, const mpz_class &b) noexcept
{
    // The padded buffers below are heap allocations, and this function is
    // noexcept (the card protocol's key-match checks rely on that). Fail
    // closed on bad_alloc instead of terminating: reporting "not equal" is
    // always the safe answer for a comparison that could not run.
    try {
        size_t a_size = mpz_sizeinbase(a.get_mpz_t(), 2);
        size_t b_size = mpz_sizeinbase(b.get_mpz_t(), 2);

        size_t a_bytes = (a_size + 7) / 8;
        size_t b_bytes = (b_size + 7) / 8;

        size_t max_bytes = std::max(a_bytes, b_bytes);
        if (max_bytes < 32)
            max_bytes = 32;

        std::vector<unsigned char> a_padded(max_bytes, 0);
        const ScopedSecureClearBytes a_padded_guard(a_padded);
        std::vector<unsigned char> b_padded(max_bytes, 0);
        const ScopedSecureClearBytes b_padded_guard(b_padded);

        size_t a_exported = 0, b_exported = 0;
        // Both operands use the same explicit big-endian byte order, so
        // equality does not depend on the host's native endianness.
        mpz_export(a_padded.data(), &a_exported, 1, 1, 1, 0, a.get_mpz_t());
        mpz_export(b_padded.data(), &b_exported, 1, 1, 1, 0, b.get_mpz_t());

        unsigned char result = 0;

        for (size_t i = 0; i < max_bytes; ++i) {
            unsigned char a_byte = a_padded[i];
            unsigned char b_byte = b_padded[i];
            result |= static_cast<unsigned char>(a_byte ^ b_byte);
        }

        size_t len_diff = a_exported ^ b_exported;
        for (size_t i = 0; i < sizeof(size_t); ++i) {
            result |= static_cast<unsigned char>((len_diff >> (i * 8)) & 0xFF);
        }

        // mpz_sgn returns: 1 if value > 0, 0 if value == 0, -1 if value < 0.
// Compare signs in constant time: if signs differ, values cannot be equal.
// a_sgn and b_sgn are int values from mpz_sgn (+1, 0, -1); comparing them
// directly detects when one value is negative and the other is non-negative.
// This covers the full sign space including zero, so e.g. a positive value
// and zero are correctly reported as not equal. This is essential for
// comparisons whose outcome could leak secret key material (e.g. g^sk == h checks),
// where a negative zero or positive/negative ambiguity would be exploitable.
        const int a_sgn = mpz_sgn(a.get_mpz_t());
        const int b_sgn = mpz_sgn(b.get_mpz_t());
        if (a_sgn != b_sgn) {
            result |= 1u;
        }

        // The guards wipe the exported secret-derived bytes on every exit
        // path, including a bad_alloc from the second vector's allocation
        // (which the explicit cleanse this replaced did not cover).
        return result == 0;
    } catch (...) {
        return false;
    }
}

bool BayerGrothShuffle::constantTimeEquals(const unsigned char *a, size_t a_len,
                                           const unsigned char *b, size_t b_len) noexcept
{
    // A null buffer with a non-zero length cannot be read: report inequality
    // instead of dereferencing it (this function is noexcept, so the
    // dereference would be unrecoverable UB rather than a catchable error).
    // Null with length 0 is a valid empty buffer and falls through.
    if ((a_len > 0 && a == nullptr) || (b_len > 0 && b == nullptr)) {
        return false;
    }
    size_t len_diff = a_len ^ b_len;
    unsigned char result = 0;
    size_t max_len = a_len > b_len ? a_len : b_len;
    for (size_t i = 0; i < max_len; ++i) {
        unsigned char a_byte = i < a_len ? a[i] : 0;
        unsigned char b_byte = i < b_len ? b[i] : 0;
        result |= static_cast<unsigned char>(a_byte ^ b_byte);
    }
    for (size_t i = 0; i < sizeof(size_t); ++i) {
        result |= static_cast<unsigned char>((len_diff >> (i * 8)) & 0xFF);
    }
    return result == 0;
}

void BayerGrothShuffle::generateCommitments(const PublicKey &pk, size_t n, ShuffleProof &proof,
                                            std::vector<std::vector<mpz_class>> &S_matrix)
{

    // assign() (not resize()) so every row is replaced: a reused proof from a
    // differently sized shuffle must not keep stale rows. S is the caller's
    // matrix, filled in place so the caller can guard (wipe) it from the
    // first draw; a throw here leaves a partially filled, still-guarded S.
    S_matrix.assign(n, std::vector<mpz_class>(n));
    proof.A.assign(n, std::vector<mpz_class>(n));
    proof.B.assign(n, std::vector<mpz_class>(n));
    proof.D.assign(n, std::vector<mpz_class>(n));

    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            S_matrix[i][j] = getRandomExponent(pk.q);
            const mpz_class &s = S_matrix[i][j];
            mpz_powm(proof.A[i][j].get_mpz_t(), pk.g.get_mpz_t(), s.get_mpz_t(), pk.p.get_mpz_t());
            mpz_powm(proof.B[i][j].get_mpz_t(), pk.h.get_mpz_t(), s.get_mpz_t(), pk.p.get_mpz_t());

            // D_ij = A_ij * B_ij: derived from the same secret exponent, not
            // freshly random. A prover-chosen random D would be free data --
            // the verifier's only D check is d == prod_i D[i][perm[i]], which
            // any (D, d) pair satisfies trivially if the prover picks both.
            // Binding D to A and B entrywise makes that check constrain the
            // statement instead.
            proof.D[i][j] = modMul(proof.A[i][j], proof.B[i][j], pk.p);
        }
    }
}

mpz_class BayerGrothShuffle::computeChallenge(const PublicKey &pk,
                                              const std::vector<Ciphertext> &input,
                                              const std::vector<Ciphertext> &output,
                                              const std::vector<size_t> &permutation,
                                              const ShuffleProof &proof) const
{

    if (pk.q <= ONE) {
        throw std::invalid_argument(
            "Public key subgroup order q must be greater than 1 for the challenge");
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;

    EvpMdCtx evpCtx;
    if (EVP_DigestInit_ex(evpCtx.get(), EVP_sha512(), nullptr) != 1) {
        throw std::runtime_error("Failed to initialize EVP digest context");
    }

    unsigned char domain_sep = 0x01;
    // Use sizeof-1 to exclude the null terminator; PROTOCOL_ID has no embedded nulls.
    if (EVP_DigestUpdate(evpCtx.get(), &domain_sep, sizeof(domain_sep)) != 1 ||
        EVP_DigestUpdate(evpCtx.get(), PROTOCOL_ID, sizeof(PROTOCOL_ID) - 1) != 1) {
        throw std::runtime_error("Failed to update EVP digest with protocol fields");
    }

    // A's outer size is framed here as `n`, before the public key. B and D
    // frame their outer sizes inline below; the placement difference is
    // cosmetic (the byte stream is unambiguous either way) and the layout
    // is pinned by the known-answer tests, so it must not change.
    // One row-hashing loop for A/B/D: identical framing for each matrix
    // (outer size handled separately below for B/D, and as `n` for A).
    const auto digestMatrixRows = [&evpCtx](const std::vector<std::vector<mpz_class>> &m) {
        for (const auto &row : m) {
            digestSizeT(evpCtx.get(), row.size());
            for (const auto &val : row) {
                hashMpzToDigest(evpCtx.get(), val);
            }
        }
    };

    size_t n = proof.A.size();
    digestSizeT(evpCtx.get(), n);

    hashMpzToDigest(evpCtx.get(), pk.g);
    hashMpzToDigest(evpCtx.get(), pk.h);
    hashMpzToDigest(evpCtx.get(), pk.q);
    hashMpzToDigest(evpCtx.get(), pk.p);

    digestMatrixRows(proof.A);

    // Hash the outer size of B and D as well as their rows: otherwise an
    // extra empty row is invisible to the transcript.
    digestSizeT(evpCtx.get(), n);
    digestMatrixRows(proof.B);

    digestSizeT(evpCtx.get(), n);
    digestMatrixRows(proof.D);

    size_t perm_size = permutation.size();
    digestSizeT(evpCtx.get(), perm_size);
    for (size_t i = 0; i < perm_size; ++i) {
        digestSizeT(evpCtx.get(), permutation[i]);
    }

    size_t input_size = input.size();
    digestSizeT(evpCtx.get(), input_size);

    for (const auto &ct : input) {
        hashMpzToDigest(evpCtx.get(), ct.a);
        hashMpzToDigest(evpCtx.get(), ct.b);
    }

    size_t output_size = output.size();
    digestSizeT(evpCtx.get(), output_size);

    for (const auto &ct : output) {
        hashMpzToDigest(evpCtx.get(), ct.a);
        hashMpzToDigest(evpCtx.get(), ct.b);
    }

    if (EVP_DigestFinal_ex(evpCtx.get(), hash, &hash_len) != 1) {
        throw std::runtime_error("Failed to finalize EVP digest");
    }

    if (hash_len < TRUNCATED_HASH_LEN) {
        throw std::runtime_error("Hash output too short for secure challenge");
    }

    // Import the 64-byte digest as one big-endian integer instead of
    // shifting/adding in a 64-iteration mpz loop (same value: hash[0] is the
    // most significant byte).
    mpz_class challenge;
    mpz_import(challenge.get_mpz_t(), TRUNCATED_HASH_LEN, 1, 1, 1, 0, hash);

    OPENSSL_cleanse(hash, TRUNCATED_HASH_LEN);

    return challenge % pk.q;
}

void BayerGrothShuffle::computeResponses(const PublicKey &pk,
                                         const std::vector<std::vector<mpz_class>> &S_matrix,
                                         const std::vector<mpz_class> &inputRand,
                                         const std::vector<mpz_class> &outputRand,
                                         const std::vector<size_t> &permutation,
                                         const mpz_class &challenge, ShuffleProof &proof)
{

    size_t n = permutation.size();

    proof.z1.resize(n);
    proof.z2.resize(n);
    proof.z3.resize(n);
    proof.z4.resize(n);
    proof.z5.resize(n);
    proof.z6.resize(n);
    proof.z7.resize(n);
    proof.z8.resize(n);
    proof.z9 = ZERO;
    proof.z10 = ZERO;

    std::vector<size_t> inv_perm(n);
    // The inverse permutation is as secret as the permutation itself; wipe
    // its heap storage on every exit path (including a throw below).
    const ScopedSecureClearPermutation inv_perm_guard(inv_perm);
    for (size_t j = 0; j < n; ++j) {
        inv_perm[permutation[j]] = j;
    }

    // Row/col sums with a single final reduction per sum: accumulating raw
    // (unreduced) values and reducing once at the end avoids 2n^2 modular
    // divisions. Entries are in [0, q), so each raw sum stays below n*q --
    // small next to the exponentiations elsewhere.
    std::vector<mpz_class> row_sum(n, ZERO);
    const ScopedSecureClearVector row_sum_guard(row_sum);
    std::vector<mpz_class> col_sum(n, ZERO);
    const ScopedSecureClearVector col_sum_guard(col_sum);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            row_sum[i] += S_matrix[i][j];
            col_sum[j] += S_matrix[i][j];
        }
    }
    for (size_t i = 0; i < n; ++i) {
        row_sum[i] = modAdd(row_sum[i], ZERO, pk.q);
        col_sum[i] = modAdd(col_sum[i], ZERO, pk.q);
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term;
        const ScopedSecureClear term_guard(term);
        term = modMul(inputRand[permutation[i]], challenge, pk.q);
        proof.z1[i] = modAdd(outputRand[i], term, pk.q);
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term;
        const ScopedSecureClear term_guard(term);
        term = modMul(row_sum[i], challenge, pk.q);
        proof.z2[i] = modAdd(inputRand[i], term, pk.q);
    }

    for (size_t i = 0; i < n; ++i) {
        proof.z3[i] = S_matrix[i][permutation[i]];
    }

    for (size_t i = 0; i < n; ++i) {
        proof.z4[i] = S_matrix[inv_perm[i]][i];
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term_row;
        const ScopedSecureClear term_row_guard(term_row);
        mpz_class term_col;
        const ScopedSecureClear term_col_guard(term_col);
        term_row = modMul(row_sum[i], challenge, pk.q);
        term_col = modMul(col_sum[i], challenge, pk.q);

        // z5 and z8 are both row_sum * challenge mod q: they are duplicated
        // because in verifyEquations, z5 is checked against g^{row_sum*c} (A
        // base) and z8 is checked against h^{row_sum*c} (B base). The duplication
        // allows the same response to be verified under both group elements.
        proof.z5[i] = term_row;
        proof.z8[i] = term_row;
        // z6 and z7 are both col_sum * challenge mod q: they are duplicated
        // because in verifyEquations, z6 is checked against h^{col_sum*c} (B
        // base) and z7 is checked against g^{col_sum*c} (A base). The duplication
        // allows the same response to be verified under both group elements.
        proof.z6[i] = term_col;
        proof.z7[i] = term_col;
    }

    mpz_class sum_all_s;
    const ScopedSecureClear sum_all_s_guard(sum_all_s);
    for (size_t i = 0; i < n; ++i) {
        sum_all_s += row_sum[i];
    }
    sum_all_s = modAdd(sum_all_s, ZERO, pk.q);

    // Commit to the total of all secret exponents (challenge * sum of all S exponents).
    // In honest proofs SA == SB so the total of all secret exponents is identical
    // when summed from A and B respectively, hence z9 and z10 commit to the same
    // value.  verifyEquations checks each side independently against its own
    // commitment product (A rows vs B rows) — the equality is an invariant of
    // the honest protocol but remains a separate field so that a cheating prover
    // cannot independently vary the two sides without detection.
    mpz_class sum_s_c;
    const ScopedSecureClear sum_s_c_guard(sum_s_c);
    sum_s_c = modMul(sum_all_s, challenge, pk.q);
    proof.z9 = sum_s_c;
    proof.z10 = sum_s_c;

    mpz_class prod_d = ONE;
    for (size_t i = 0; i < n; ++i) {
        prod_d = modMul(prod_d, proof.D[i][permutation[i]], pk.p);
    }
    proof.d = prod_d;
}

std::vector<Ciphertext> BayerGrothShuffle::shuffle(const PublicKey &pk,
                                                   const std::vector<Ciphertext> &input,
                                                   const std::vector<mpz_class> &randomness,
                                                   const std::vector<size_t> &permutation,
                                                   ShuffleProof &proof)
{

    if (!isValidPublicKeyCached(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }

    size_t n = input.size();

    if (n == 0) {
        throw std::invalid_argument("Input array cannot be empty");
    }
    if (n > MAX_SHUFFLE_SIZE) {
        throw std::invalid_argument("Shuffle size exceeds maximum allowed (" +
                                    std::to_string(MAX_SHUFFLE_SIZE) + ")");
    }
    if (randomness.size() != n) {
        throw std::invalid_argument("Randomness size must match input size");
    }
    if (permutation.size() != n) {
        throw std::invalid_argument("Permutation size must match input size");
    }

    std::vector<size_t> count(n, 0);
    for (size_t p : permutation) {
        if (p >= n) {
            throw std::invalid_argument("Invalid permutation value");
        }
        count[p]++;
    }
    for (size_t i = 0; i < n; ++i) {
        if (count[i] != 1) {
            throw std::invalid_argument("Invalid permutation: must be a bijection");
        }
    }

    // Validate every input ciphertext and randomness once, up front. The
    // public key was validated above, so the loop below uses the unchecked
    // path instead of redoing two 100-round Miller-Rabin tests per element
    // (previously via reEncrypt()).
    for (size_t i = 0; i < n; ++i) {
        if (!isSubgroupElement(input[i].a, pk)) {
            throw std::invalid_argument("Input ciphertext a must be in order-q subgroup");
        }
        if (!isValidElement(input[i].b, pk.p)) {
            throw std::invalid_argument("Input ciphertext b component must be in range [1, p)");
        }
        if (randomness[i] < ZERO || randomness[i] >= pk.q) {
            throw std::invalid_argument("Re-encryption randomness must be in range [0, q)");
        }
    }

    // outputRand holds fresh secret exponents for the whole shuffle; guard
    // it like the S matrix below so every exit path (including a throw from
    // generateCommitments/computeChallenge) wipes it instead of leaving it
    // in freed heap memory.
    std::vector<mpz_class> outputRand(n);
    const ScopedSecureClearVector output_rand_guard(outputRand);
    for (size_t i = 0; i < n; ++i) {
        outputRand[i] = getRandomExponent(pk.q);
    }

    std::vector<Ciphertext> output(n);
    for (size_t i = 0; i < n; ++i) {
        // output[i] is input[perm[i]] re-encrypted by randomness[perm[i]] and
        // then by outputRand[i]. The two re-encryptions combine into one
        // exponentiation by their sum, which is exactly the exponent the
        // verifier reconstructs in verifyEquations.
        const size_t src = permutation[i];
        mpz_class total_rand;
        const ScopedSecureClear total_rand_guard(total_rand);
        total_rand = modAdd(randomness[src], outputRand[i], pk.q);
        Ciphertext ct = reEncryptUnchecked(pk, input[src], total_rand);
        output[i] = std::move(ct);
    }

    // S is a local secret (the commitment exponents): wipe it when this
    // scope exits on *every* path, including a computeChallenge() or
    // computeResponses() failure -- clearing only on the success path below
    // would leave the exponents resident in freed heap memory after a throw.
    // S is guarded before generateCommitments() fills it in place, so a
    // throw mid-generation (e.g. a CSPRNG failure) still wipes the
    // partially filled exponents instead of leaving them in freed heap.
    std::vector<std::vector<mpz_class>> S_matrix;
    const ScopedSecureClearMatrix s_guard(S_matrix);
    generateCommitments(pk, n, proof, S_matrix);

    mpz_class challenge = computeChallenge(pk, input, output, permutation, proof);

    mpz_class sum_output_rand;
    const ScopedSecureClear sum_output_guard(sum_output_rand);
    for (size_t i = 0; i < n; ++i) {
        sum_output_rand += outputRand[i];
    }
    sum_output_rand = modAdd(sum_output_rand, ZERO, pk.q);
    mpz_class sum_input_rand;
    const ScopedSecureClear sum_input_guard(sum_input_rand);
    for (size_t i = 0; i < n; ++i) {
        sum_input_rand += randomness[i];
    }
    sum_input_rand = modAdd(sum_input_rand, ZERO, pk.q);
    mpz_class expected_sum_z1;
    const ScopedSecureClear expected_sum_guard(expected_sum_z1);
    expected_sum_z1 = modAdd(sum_output_rand, modMul(challenge, sum_input_rand, pk.q), pk.q);

    computeResponses(pk, S_matrix, randomness, outputRand, permutation, challenge, proof);
    // S_matrix is wiped by s_guard when this function returns.

    // The honest z1[i] = outputRand[i] + challenge*inputRand[perm[i]] already
    // sum to expected_sum_z1 over i (the permutation is a bijection, so
    // summing inputRand[perm[i]] gives sum_input_rand): no z1 adjustment is
    // needed, and t/u commit to that sum directly.
    proof.t = modExp(pk.g, expected_sum_z1, pk.p);
    proof.u = modExp(pk.h, expected_sum_z1, pk.p);

    return output;
}

bool BayerGrothShuffle::verifyEquations(const PublicKey &pk, const std::vector<Ciphertext> &input,
                                        const std::vector<Ciphertext> &output,
                                        const std::vector<size_t> &permutation,
                                        const ShuffleProof &proof, const mpz_class &challenge) const
{

    // isValidPublicKey() is checked once by verify(); repeating it here would
    // redo two 100-round Miller-Rabin tests and two full exponentiations.
    size_t n = input.size();

    if (n != proof.A.size() || n != proof.B.size() || n != proof.D.size()) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (proof.A[i].size() != n || proof.B[i].size() != n || proof.D[i].size() != n) {
            return false;
        }
    }

    if (proof.z1.size() != n || proof.z2.size() != n || proof.z3.size() != n ||
        proof.z4.size() != n || proof.z5.size() != n || proof.z6.size() != n ||
        proof.z7.size() != n || proof.z8.size() != n) {
        return false;
    }

    for (size_t i = 0; i < n; ++i) {
        if (proof.z1[i] < ZERO || proof.z1[i] >= pk.q || proof.z2[i] < ZERO ||
            proof.z2[i] >= pk.q || proof.z3[i] < ZERO || proof.z3[i] >= pk.q ||
            proof.z4[i] < ZERO || proof.z4[i] >= pk.q || proof.z5[i] < ZERO ||
            proof.z5[i] >= pk.q || proof.z6[i] < ZERO || proof.z6[i] >= pk.q ||
            proof.z7[i] < ZERO || proof.z7[i] >= pk.q || proof.z8[i] < ZERO ||
            proof.z8[i] >= pk.q) {
            return false;
        }
    }

    if (proof.z9 < ZERO || proof.z9 >= pk.q || proof.z10 < ZERO || proof.z10 >= pk.q ||
        !isSubgroupElement(proof.t, pk) || !isSubgroupElement(proof.u, pk) ||
        !isSubgroupElement(proof.d, pk)) {
        return false;
    }

    // A and B must commit to the same exponent matrix. The row, column and
    // total responses derived from A must therefore match those derived from
    // B; otherwise a cheating prover could commit A and B independently.
    // Every value compared in verifyEquations is public (proof fields and
    // exponentiations of public values by the public challenge), so plain
    // == is used here: constantTimeEquals is reserved for comparisons whose
    // outcome could leak a secret (e.g. cooperativeReveal's g^sk == h check).
    for (size_t i = 0; i < n; ++i) {
        if (proof.z5[i] != proof.z8[i] || proof.z6[i] != proof.z7[i]) {
            return false;
        }
    }
    // z9 and z10 both commit to (challenge × total of all secret exponents).
    // In honest proofs they are equal since SA == SB; a forged proof may set
    // them apart to match mismatched A/B commitment totals. This early check
    // rejects that shape before the heavier checks below (each side is also
    // checked independently against its own commitment product).
    if (proof.z9 != proof.z10) {
        return false;
    }

    // Validate the ciphertext pairs before the O(n^2) commitment loop: this
    // is only O(n) Jacobi/range checks and rejects malformed statements
    // without paying for the matrix scan. a components must be subgroup
    // members (honest a = g^r); b stays range-checked only because it
    // carries the message's coset.
    for (size_t i = 0; i < n; ++i) {
        if (!isSubgroupElement(input[i].a, pk) || !isValidElement(input[i].b, pk.p) ||
            !isSubgroupElement(output[i].a, pk) || !isValidElement(output[i].b, pk.p)) {
            return false;
        }
    }

    // Cheap shape/range/equality rejections and ciphertext validation above
    // run before the O(n^2) commitment loop below, so malformed inputs are
    // refused in O(n).
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            // Honest commitments are powers of g/h, hence subgroup members.
            // D needs no separate membership test: it must equal A_ij * B_ij
            // entrywise (see generateCommitments), which also makes D a
            // subgroup member and leaves it no prover-free choice.
            if (!isSubgroupElement(proof.A[i][j], pk) || !isSubgroupElement(proof.B[i][j], pk) ||
                proof.D[i][j] != modMul(proof.A[i][j], proof.B[i][j], pk.p)) {
                return false;
            }
        }
    }

    // Permutation size/bijection was already checked in verify() before
    // hashing; verifyEquations assumes it holds.

    // Single-reduction accumulation (as in computeResponses): raw sum, one
    // reduction at the end, instead of n modular divisions.
    mpz_class sum_z1 = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_z1 += proof.z1[i];
    }
    sum_z1 = modAdd(sum_z1, ZERO, pk.q);

    mpz_class g_sum_z1 = modExp(pk.g, sum_z1, pk.p);
    if (g_sum_z1 != proof.t) {
        return false;
    }

    mpz_class h_sum_z1 = modExp(pk.h, sum_z1, pk.p);
    if (h_sum_z1 != proof.u) {
        return false;
    }

    for (size_t i = 0; i < n; ++i) {
        const size_t src = permutation[i];
        const mpz_class input_rand = modSub(proof.z2[src], proof.z5[src], pk.q);
        const mpz_class output_rand =
            modSub(proof.z1[i], modMul(challenge, input_rand, pk.q), pk.q);
        const mpz_class exponent = modAdd(input_rand, output_rand, pk.q);

        const mpz_class expected_a = modMul(input[src].a, modExp(pk.g, exponent, pk.p), pk.p);
        const mpz_class expected_b = modMul(input[src].b, modExp(pk.h, exponent, pk.p), pk.p);
        if (expected_a != output[i].a || expected_b != output[i].b) {
            return false;
        }
    }

    mpz_class input_a_product = ONE;
    mpz_class output_a_product = ONE;
    mpz_class input_b_product = ONE;
    mpz_class output_b_product = ONE;
    for (size_t i = 0; i < n; ++i) {
        input_a_product = modMul(input_a_product, input[i].a, pk.p);
        output_a_product = modMul(output_a_product, output[i].a, pk.p);
        input_b_product = modMul(input_b_product, input[i].b, pk.p);
        output_b_product = modMul(output_b_product, output[i].b, pk.p);
    }

    mpz_class sum_z2 = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_z2 += proof.z2[i];
    }
    sum_z2 = modAdd(sum_z2, ZERO, pk.q);
    mpz_class reencryption_exponent =
        modMul(modSub(challenge, ONE, pk.q), modSub(sum_z2, proof.z9, pk.q), pk.q);

    mpz_class input_a_inverse = modInv(input_a_product, pk.p);
    mpz_class expected_t = modMul(output_a_product, input_a_inverse, pk.p);
    expected_t = modMul(expected_t, modExp(pk.g, reencryption_exponent, pk.p), pk.p);
    if (expected_t != proof.t) {
        return false;
    }

    mpz_class input_b_inverse = modInv(input_b_product, pk.p);
    mpz_class expected_u = modMul(output_b_product, input_b_inverse, pk.p);
    expected_u = modMul(expected_u, modExp(pk.h, reencryption_exponent, pk.p), pk.p);
    if (expected_u != proof.u) {
        return false;
    }

    std::vector<size_t> inv_perm(n);
    const ScopedSecureClearPermutation inv_perm_guard(inv_perm);
    for (size_t j = 0; j < n; ++j) {
        inv_perm[permutation[j]] = j;
    }

    for (size_t i = 0; i < n; ++i) {
        if (modExp(pk.g, proof.z3[i], pk.p) != proof.A[i][permutation[i]] ||
            modExp(pk.h, proof.z3[i], pk.p) != proof.B[i][permutation[i]] ||
            modExp(pk.g, proof.z4[i], pk.p) != proof.A[inv_perm[i]][i] ||
            modExp(pk.h, proof.z4[i], pk.p) != proof.B[inv_perm[i]][i]) {
            return false;
        }
    }

    // Row, column and total products of A^c / B^c. The group is abelian,
    // so prod_j A_ij^c == (prod_j A_ij)^c: accumulate each row/column/total
    // product with multiplications only (2n^2 modMuls) and exponentiate
    // once per row/column (4n powms), instead of raising every entry to c
    // (2n^2 powms). The result is bit-identical. No n x n pow matrices are
    // materialized -- at the n=1000 cap those were hundreds of MB allocated
    // on attacker-controlled verify() input. Column checks run after the
    // pass; the total product follows from the row products.
    std::vector<mpz_class> prod_A_col(n, ONE);
    std::vector<mpz_class> prod_B_col(n, ONE);
    mpz_class prod_A_all_pow = ONE;
    mpz_class prod_B_all_pow = ONE;
    for (size_t i = 0; i < n; ++i) {
        mpz_class prod_A_row = ONE;
        mpz_class prod_B_row = ONE;
        for (size_t j = 0; j < n; ++j) {
            prod_A_row = modMul(prod_A_row, proof.A[i][j], pk.p);
            prod_B_row = modMul(prod_B_row, proof.B[i][j], pk.p);
            prod_A_col[j] = modMul(prod_A_col[j], proof.A[i][j], pk.p);
            prod_B_col[j] = modMul(prod_B_col[j], proof.B[i][j], pk.p);
        }

        const mpz_class prod_A_row_c = modExp(prod_A_row, challenge, pk.p);
        const mpz_class prod_B_row_c = modExp(prod_B_row, challenge, pk.p);
        prod_A_all_pow = modMul(prod_A_all_pow, prod_A_row_c, pk.p);
        prod_B_all_pow = modMul(prod_B_all_pow, prod_B_row_c, pk.p);
        if (modExp(pk.g, proof.z5[i], pk.p) != prod_A_row_c) {
            return false;
        }
        if (modExp(pk.h, proof.z8[i], pk.p) != prod_B_row_c) {
            return false;
        }
    }

    for (size_t i = 0; i < n; ++i) {
        if (modExp(pk.h, proof.z6[i], pk.p) != modExp(prod_B_col[i], challenge, pk.p) ||
            modExp(pk.g, proof.z7[i], pk.p) != modExp(prod_A_col[i], challenge, pk.p)) {
            return false;
        }
    }

    if (modExp(pk.g, proof.z9, pk.p) != prod_A_all_pow ||
        modExp(pk.h, proof.z10, pk.p) != prod_B_all_pow) {
        return false;
    }

    mpz_class expected_d = ONE;
    for (size_t i = 0; i < n; ++i) {
        expected_d = modMul(expected_d, proof.D[i][permutation[i]], pk.p);
    }
    if (proof.d != expected_d) {
        return false;
    }

    return true;
}

bool BayerGrothShuffle::verify(const PublicKey &pk, const std::vector<Ciphertext> &input,
                               const std::vector<Ciphertext> &output,
                               const std::vector<size_t> &permutation,
                               const ShuffleProof &proof) const noexcept
{

    if (!isValidPublicKeyCached(pk)) {
        return false;
    }

    if (input.size() != output.size()) {
        return false;
    }

    if (input.empty()) {
        return false;
    }

    // Mirror shuffle()'s cap so a hostile proof cannot force verification
    // work far beyond what shuffle() produces.
    if (input.size() > MAX_SHUFFLE_SIZE) {
        return false;
    }

    // Reject dimension mismatches before hashing: computeChallenge walks the
    // full proof, so a hostile proof with huge/ragged matrices would force
    // hashing work (and memory) far beyond what shuffle() produces.
    const size_t n = input.size();
    if (permutation.size() != n || proof.A.size() != n || proof.B.size() != n ||
        proof.D.size() != n || proof.z1.size() != n || proof.z2.size() != n ||
        proof.z3.size() != n || proof.z4.size() != n || proof.z5.size() != n ||
        proof.z6.size() != n || proof.z7.size() != n || proof.z8.size() != n) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (proof.A[i].size() != n || proof.B[i].size() != n || proof.D[i].size() != n) {
            return false;
        }
    }
    // The seen-vector allocation is inside a try block like the hashing and
    // equation checks below: verify() is noexcept, so an allocation failure
    // here must fail closed (return false), not terminate.
    // Use std::vector<char> instead of std::vector<bool> to avoid
    // proxy-reference pitfalls and ensure well-defined element access.
    try {
        std::vector<char> seen(n, 0);
        for (size_t p : permutation) {
            if (p >= n || seen[p]) {
                return false;
            }
            seen[p] = 1;
        }
    } catch (...) {
        return false;
    }

    mpz_class challenge;
    try {
        challenge = computeChallenge(pk, input, output, permutation, proof);
    } catch (...) {
        return false;
    }

    try {
        return verifyEquations(pk, input, output, permutation, proof, challenge);
    } catch (...) {
        return false;
    }
}

mpz_class BayerGrothShuffle::modExp(const mpz_class &base, const mpz_class &exp,
                                    const mpz_class &mod) noexcept
{
    if (exp < ZERO || mod <= ONE) {
        return mpz_class(0);
    }
    mpz_class result;
    // mpz_powm's behavior is undefined for a negative exponent, so the
    // guard above must reject it before the call. The returned result is
    // the canonical residue in [0, mod), matching modAdd/modSub/modMul.
    mpz_powm(result.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return result;
}

mpz_class BayerGrothShuffle::modInv(const mpz_class &a, const mpz_class &mod) noexcept(false)
{
    if (a == ZERO) {
        throw std::invalid_argument("Cannot compute modular inverse of zero");
    }
    if (mod <= ZERO) {
        throw std::invalid_argument("Modulus must be positive");
    }
    mpz_class result;
    if (mpz_invert(result.get_mpz_t(), a.get_mpz_t(), mod.get_mpz_t()) == 0) {
        throw std::runtime_error("Modular inverse does not exist");
    }
    return result;
}

mpz_class BayerGrothShuffle::modAdd(const mpz_class &a, const mpz_class &b,
                                    const mpz_class &mod) noexcept
{
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    // Fast path for in-range operands (the overwhelmingly common case in
    // the shuffle loops): a single conditional subtraction instead of a
    // full division. Out-of-range operands fall back to canonicalizing
    // first, which keeps the result identical for every input.
    if (a >= ZERO && a < mod && b >= ZERO && b < mod) {
        mpz_class result = a + b;
        if (result >= mod)
            result -= mod;
        return result;
    }
    mpz_class ra = a % mod;
    if (ra < 0)
        ra += mod;
    mpz_class rb = b % mod;
    if (rb < 0)
        rb += mod;
    ra += rb;
    if (ra >= mod)
        ra -= mod;
    return ra;
}

mpz_class BayerGrothShuffle::modSub(const mpz_class &a, const mpz_class &b,
                                    const mpz_class &mod) noexcept
{
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    if (a >= ZERO && a < mod && b >= ZERO && b < mod) {
        mpz_class result = a - b;
        if (result < 0)
            result += mod;
        return result;
    }
    mpz_class ra = a % mod;
    if (ra < 0)
        ra += mod;
    mpz_class rb = b % mod;
    if (rb < 0)
        rb += mod;
    ra -= rb;
    if (ra < 0)
        ra += mod;
    return ra;
}

mpz_class BayerGrothShuffle::modMul(const mpz_class &a, const mpz_class &b,
                                    const mpz_class &mod) noexcept
{
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    // Multiply then reduce mod mod. The % operator uses GMP's mpz_mod which
    // always returns a non-negative result for positive modulus, but we
    // defensively adjust for the unlikely case of a negative intermediate
    // resulting from the intermediate product a*b before reduction.
    mpz_class result = a * b;
    result %= mod;
    if (result < 0)
        result += mod;
    return result;
}

mpz_class BayerGrothShuffle::modDiv(const mpz_class &a, const mpz_class &b,
                                    const mpz_class &mod) noexcept(false)
{
    if (b == ZERO) {
        throw std::invalid_argument("Division by zero in modular arithmetic");
    }
    if (mod <= ZERO) {
        throw std::invalid_argument("Modulus must be positive");
    }
    mpz_class b_inv;
    if (mpz_invert(b_inv.get_mpz_t(), b.get_mpz_t(), mod.get_mpz_t()) == 0) {
        throw std::runtime_error("Modular inverse does not exist");
    }
    return modMul(a, b_inv, mod);
}

size_t estimateProofSize(const ShuffleProof &proof) noexcept
{
    size_t size = 0;
    const auto addMatrix = [&size](const std::vector<std::vector<mpz_class>> &m) {
        for (const auto &row : m) {
            for (const auto &val : row) {
                size += serializedMpzSize(val);
            }
        }
    };
    const auto addVector = [&size](const std::vector<mpz_class> &v) {
        for (const auto &val : v) {
            size += serializedMpzSize(val);
        }
    };
    addMatrix(proof.A);
    addMatrix(proof.B);
    addMatrix(proof.D);
    addVector(proof.z1);
    addVector(proof.z2);
    addVector(proof.z3);
    addVector(proof.z4);
    addVector(proof.z5);
    addVector(proof.z6);
    addVector(proof.z7);
    addVector(proof.z8);
    size += serializedMpzSize(proof.z9);
    size += serializedMpzSize(proof.z10);
    size += serializedMpzSize(proof.t);
    size += serializedMpzSize(proof.u);
    size += serializedMpzSize(proof.d);
    return size;
}

size_t estimateCiphertextSize(const Ciphertext &ct) noexcept
{
    return serializedMpzSize(ct.a) + serializedMpzSize(ct.b);
}

} // namespace BayerGroth
