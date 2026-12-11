#include "bayer_groth_shuffle.h"
#include "crypto_utils.h"
#include <stdexcept>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <cstring>
#include <cstddef>
#include <numeric>
#include <limits>

namespace BayerGroth {

namespace {

static const mpz_class ZERO(0);
static const mpz_class ONE(1);
static const mpz_class TWO(2);
static constexpr int PRIME_ITERATIONS = 100;
static constexpr int KEYGEN_PRIME_ITERATIONS = 40;
static constexpr size_t MAX_SHUFFLE_SIZE = 1000;
static constexpr char PROTOCOL_ID[] = "BayerGroth2012-Shuffle-v1";

// Fixed 8-byte big-endian length framing for the Fiat-Shamir transcript.
// Using sizeof(size_t) would make the challenge platform-dependent (4-byte
// framing on 32-bit, 8-byte on 64-bit), breaking cross-platform verification.
static void digestSizeT(EVP_MD_CTX* ctx, size_t value) {
    unsigned char bytes[8];
    constexpr size_t byte_count = 8;
    for (size_t i = 0; i < byte_count; ++i) {
        const size_t shift = (byte_count - 1 - i) * 8;
        bytes[i] = static_cast<unsigned char>((value >> shift) & 0xFF);
    }
    if (EVP_DigestUpdate(ctx, bytes, byte_count) != 1) {
        throw std::runtime_error("Failed to update EVP digest");
    }
}

static bool isValidElement(const mpz_class& val, const mpz_class& mod) noexcept {
    return val > ZERO && val < mod;
}

static size_t serializedMpzSize(const mpz_class& v) noexcept {
    return (mpz_sizeinbase(v.get_mpz_t(), 2) + 7) / 8;
}

struct EvpMdCtx {
    EVP_MD_CTX* ctx;
    EvpMdCtx() : ctx(EVP_MD_CTX_new()) {
        if (!ctx) throw std::runtime_error("Failed to create EVP_MD_CTX");
    }
    ~EvpMdCtx() {
        if (ctx) EVP_MD_CTX_free(ctx);
    }
    EvpMdCtx(const EvpMdCtx&) = delete;
    EvpMdCtx& operator=(const EvpMdCtx&) = delete;
    EVP_MD_CTX* get() noexcept { return ctx; }
    const EVP_MD_CTX* get() const noexcept { return ctx; }
};

struct GmpRandState {
    gmp_randstate_t state;
    GmpRandState() {
        gmp_randinit_default(state);
    }
    ~GmpRandState() {
        gmp_randclear(state);
    }
    GmpRandState(const GmpRandState&) = delete;
    GmpRandState& operator=(const GmpRandState&) = delete;
};

} // anonymous namespace

BayerGrothShuffle::BayerGrothShuffle(int securityParam_)
    : securityParam(securityParam_) {
    if (securityParam_ < 256 || securityParam_ > 4096) {
        throw std::invalid_argument("Security parameter must be between 256 and 4096 bits");
    }
    // No member RNG to seed: all randomness comes from getSecureRandom()
    // (OpenSSL RAND_bytes / /dev/urandom). The mt19937_64 used at call sites
    // only draws permutations, where determinism is a feature, not a secret.
}

BayerGrothShuffle::~BayerGrothShuffle() noexcept = default;

KeyPair::KeyPair(KeyPair&& other) noexcept
    : pk(std::move(other.pk)), sk(std::move(other.sk)) {
    secureClearMpz(other.sk);
}

KeyPair& KeyPair::operator=(KeyPair&& other) noexcept {
    if (this != &other) {
        secureClearMpz(sk);
        pk = std::move(other.pk);
        sk = std::move(other.sk);
        secureClearMpz(other.sk);
    }
    return *this;
}

KeyPair::~KeyPair() {
    secureClearMpz(sk);
}

void BayerGrothShuffle::hashMpzToDigest(void* ctx_void, const mpz_class& value) {
    EVP_MD_CTX* ctx = static_cast<EVP_MD_CTX*>(ctx_void);
    // A bare concatenation of big-endian magnitudes is not injective:
    // [0x0102, 0x03] and [0x01, 0x0203] produce the same bytes, and
    // mpz_export drops the sign so -5 and 5 would collide. Commit to the
    // sign and length of every value so the transcript is unambiguous.
    const bool negative = value < ZERO;
    const size_t size = value == ZERO ? 0 : (mpz_sizeinbase(value.get_mpz_t(), 2) + 7) / 8;

    digestSizeT(ctx, negative ? 1 : 0);
    digestSizeT(ctx, size);

    if (size == 0) {
        return;
    }

    std::vector<unsigned char> bytes(size);
    size_t exported = 0;
    mpz_export(bytes.data(), &exported, 1, 1, 0, 0, value.get_mpz_t());
    if (exported > 0 && EVP_DigestUpdate(ctx, bytes.data(), exported) != 1) {
        OPENSSL_cleanse(bytes.data(), size);
        throw std::runtime_error("Failed to update EVP digest");
    }
    OPENSSL_cleanse(bytes.data(), size);
}

bool BayerGrothShuffle::isSafePrime(const mpz_class& p, const mpz_class& q) noexcept {
    if (q <= ONE) return false;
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

bool BayerGrothShuffle::isValidPublicKey(const PublicKey& pk) noexcept {
    if (pk.p <= 0 || pk.q <= 0 || pk.g <= 0 || pk.h <= 0) return false;
    if (pk.g <= ONE || pk.g >= pk.p) return false;
    if (pk.h <= ONE || pk.h >= pk.p) return false;
    if (constantTimeEquals(pk.g, pk.h)) return false;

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

    secureClearMpz(p_minus_one);

    if (!isSafePrime(pk.p, pk.q)) return false;

    return true;
}

mpz_class BayerGrothShuffle::getSecureRandom(const mpz_class& limit) {
    if (limit <= ONE) {
        return ZERO;
    }

    size_t limit_bits = mpz_sizeinbase(limit.get_mpz_t(), 2);
    size_t byte_count = (limit_bits + 7) / 8;
    // Small floor so tiny limits still draw from a few bytes (keeps rejection
    // probability negligible) without forcing 32 bytes for e.g. limit=3.
    if (byte_count < 4) byte_count = 4;

    // Compute 256^byte_count = the size of the random range [0, 256^byte_count)
    mpz_class range_pow;
    mpz_ui_pow_ui(range_pow.get_mpz_t(), 256, byte_count);

    // max_valid_plus_one is the largest multiple of limit that fits in
    // [0, 256^byte_count). Rejecting draws >= that boundary (and then taking
    // result % limit) makes the result exactly uniform over [0, limit).
    mpz_class max_valid_plus_one = (range_pow / limit) * limit;

    while (true) {
        std::vector<unsigned char> random_bytes = getRandomBytesFromDevice(byte_count);

        mpz_class result_mpz;
        mpz_import(result_mpz.get_mpz_t(), byte_count, 1, 1, 0, 0, random_bytes.data());

        const bool accepted = result_mpz < max_valid_plus_one;
        secureClearBytes(random_bytes.data(), random_bytes.size());
        if (accepted) {
            return result_mpz % limit;
        }
    }
}

mpz_class BayerGrothShuffle::generateRandomNumber(const mpz_class& limit) noexcept(false) {
    return getSecureRandom(limit);
}

mpz_class BayerGrothShuffle::getRandomExponent(const mpz_class& q) {
    mpz_class r = getSecureRandom(q);
    if (r == ZERO) {
        r = ONE;
    }
    return r;
}

std::vector<size_t> BayerGrothShuffle::generatePermutation(size_t n, std::mt19937_64& rng) noexcept(false) {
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

KeyPair BayerGrothShuffle::generateKeyPair() {
    KeyPair keyPair;

    GmpRandState randState;

    std::vector<unsigned char> seed_bytes(64);
    getRandomBytesFromDevice(seed_bytes.data(), seed_bytes.size());

    // Clear the seed immediately after seeding the randstate: the safe-prime
    // search below can run for a long time and should not keep seed material
    // resident. The randstate itself only drives public prime/generator
    // search (outputs are public); the secret key uses getSecureRandom.
    {
        mpz_class seed_mpz;
        mpz_import(seed_mpz.get_mpz_t(), seed_bytes.size(), 1, 1, 0, 0, seed_bytes.data());
        gmp_randseed(randState.state, seed_mpz.get_mpz_t());
        secureClearMpz(seed_mpz);
    }
    secureClearBytes(seed_bytes.data(), seed_bytes.size());
    seed_bytes.clear();
    seed_bytes.shrink_to_fit();

    size_t p_bits = securityParam;
    size_t q_bits = p_bits - 1;

    mpz_class p, q;

    int prime_attempts = 0;
    bool found_safe_prime = false;

    while (!found_safe_prime && prime_attempts < 10000) {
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
    if (mpz_sizeinbase(q.get_mpz_t(), 2) != q_bits ||
        mpz_sizeinbase(p.get_mpz_t(), 2) != p_bits) {
        throw std::runtime_error("Generated prime has unexpected bit length");
    }

    keyPair.pk.q = q;
    keyPair.pk.p = p;

    mpz_class g_candidate;
    mpz_class g_power;
    constexpr int MAX_GENERATOR_ATTEMPTS = 1000;
    int attempts = 0;
    bool found_generator = false;

    while (attempts < MAX_GENERATOR_ATTEMPTS) {
        mpz_urandomb(g_candidate.get_mpz_t(), randState.state, p_bits);
        g_candidate = modAdd(g_candidate, TWO, keyPair.pk.p);
        if (g_candidate >= keyPair.pk.p) {
            ++attempts;
            continue;
        }

        mpz_powm(g_power.get_mpz_t(), g_candidate.get_mpz_t(),
                 keyPair.pk.q.get_mpz_t(), keyPair.pk.p.get_mpz_t());

        if (g_power == ONE && g_candidate > ONE) {
            found_generator = true;
            break;
        }
        ++attempts;
    }

    if (!found_generator) {
        g_candidate = TWO;
        mpz_powm(g_power.get_mpz_t(), g_candidate.get_mpz_t(),
                 keyPair.pk.q.get_mpz_t(), keyPair.pk.p.get_mpz_t());
        if (g_power != ONE) {
            secureClearMpz(g_candidate);
            secureClearMpz(g_power);
            throw std::runtime_error("Failed to find valid generator g (2 is not a generator)");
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

    mpz_powm(keyPair.pk.h.get_mpz_t(), keyPair.pk.g.get_mpz_t(),
             keyPair.sk.get_mpz_t(), keyPair.pk.p.get_mpz_t());

    if (!isValidPublicKey(keyPair.pk)) {
        throw std::runtime_error("Generated invalid public key");
    }

    return keyPair;
}

Ciphertext BayerGrothShuffle::encrypt(const PublicKey& pk, const mpz_class& message) {
    if (!isValidPublicKey(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    if (message < ONE || message >= pk.p) {
        throw std::invalid_argument("Message must be in range [1, p)");
    }

    mpz_class r = getSecureRandom(pk.q);
    if (r == ZERO) {
        r = ONE;
    }

    Ciphertext ct;
    mpz_powm(ct.a.get_mpz_t(), pk.g.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    mpz_powm(ct.b.get_mpz_t(), pk.h.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    ct.b = modMul(message, ct.b, pk.p);

    return ct;
}

Ciphertext BayerGrothShuffle::reEncrypt(const PublicKey& pk, const Ciphertext& ct, const mpz_class& r) {
    if (!isValidPublicKey(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    if (!isValidElement(ct.a, pk.p) || !isValidElement(ct.b, pk.p)) {
        throw std::invalid_argument("Ciphertext components must be in range [1, p)");
    }
    if (r < ZERO || r >= pk.q) {
        throw std::invalid_argument("Re-encryption randomness must be in range [0, q)");
    }
    return reEncryptUnchecked(pk, ct, r);
}

Ciphertext BayerGrothShuffle::reEncryptUnchecked(const PublicKey& pk, const Ciphertext& ct, const mpz_class& r) {
    Ciphertext result;

    mpz_powm(result.a.get_mpz_t(), pk.g.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());
    mpz_powm(result.b.get_mpz_t(), pk.h.get_mpz_t(), r.get_mpz_t(), pk.p.get_mpz_t());

    result.a = modMul(ct.a, result.a, pk.p);
    result.b = modMul(ct.b, result.b, pk.p);

    return result;
}

mpz_class BayerGrothShuffle::decrypt(const PublicKey& pk, const mpz_class& sk, const Ciphertext& ct) const {
    if (!isValidPublicKey(pk)) {
        throw std::invalid_argument("Invalid public key parameters");
    }
    if (!isValidElement(ct.a, pk.p) || !isValidElement(ct.b, pk.p)) {
        throw std::invalid_argument("Ciphertext components must be in range [1, p)");
    }
    if (sk <= ZERO || sk >= pk.q) {
        throw std::invalid_argument("Secret key must be in range [1, q)");
    }

    mpz_class a_sk;
    mpz_powm(a_sk.get_mpz_t(), ct.a.get_mpz_t(), sk.get_mpz_t(), pk.p.get_mpz_t());
    mpz_class a_sk_inv;
    if (mpz_invert(a_sk_inv.get_mpz_t(), a_sk.get_mpz_t(), pk.p.get_mpz_t()) == 0) {
        throw std::runtime_error("Modular inverse does not exist");
    }
    mpz_class message = modMul(ct.b, a_sk_inv, pk.p);
    return message;
}

bool BayerGrothShuffle::constantTimeEquals(const mpz_class& a, const mpz_class& b) noexcept {
    size_t a_size = mpz_sizeinbase(a.get_mpz_t(), 2);
    size_t b_size = mpz_sizeinbase(b.get_mpz_t(), 2);

    size_t a_bytes = (a_size + 7) / 8;
    size_t b_bytes = (b_size + 7) / 8;

    size_t max_bytes = std::max(a_bytes, b_bytes);
    if (max_bytes < 32) max_bytes = 32;

    std::vector<unsigned char> a_padded(max_bytes, 0);
    std::vector<unsigned char> b_padded(max_bytes, 0);

    size_t a_exported = 0, b_exported = 0;
    mpz_export(a_padded.data(), &a_exported, 1, 1, 0, 0, a.get_mpz_t());
    mpz_export(b_padded.data(), &b_exported, 1, 1, 0, 0, b.get_mpz_t());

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

    const int a_sgn = mpz_sgn(a.get_mpz_t());
    const int b_sgn = mpz_sgn(b.get_mpz_t());
    result |= static_cast<unsigned char>((a_sgn - b_sgn) != 0);

    OPENSSL_cleanse(a_padded.data(), max_bytes);
    OPENSSL_cleanse(b_padded.data(), max_bytes);

    return result == 0;
}

bool BayerGrothShuffle::constantTimeEquals(const unsigned char* a, size_t a_len, const unsigned char* b, size_t b_len) noexcept {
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

std::vector<std::vector<mpz_class>> BayerGrothShuffle::generateCommitments(
    const PublicKey& pk,
    const std::vector<size_t>& permutation,
    ShuffleProof& proof) {

    const size_t n = permutation.size();

    // assign() (not resize()) so every row is replaced: a reused proof from a
    // differently sized shuffle must not keep stale rows. The secret matrix
    // S is returned to the caller, who clears it after computing responses.
    std::vector<std::vector<mpz_class>> S_matrix(n, std::vector<mpz_class>(n));
    proof.A.assign(n, std::vector<mpz_class>(n));
    proof.B.assign(n, std::vector<mpz_class>(n));
    proof.D.assign(n, std::vector<mpz_class>(n));

    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            S_matrix[i][j] = getRandomExponent(pk.q);
            const mpz_class& s = S_matrix[i][j];
            mpz_powm(proof.A[i][j].get_mpz_t(), pk.g.get_mpz_t(), s.get_mpz_t(), pk.p.get_mpz_t());
            mpz_powm(proof.B[i][j].get_mpz_t(), pk.h.get_mpz_t(), s.get_mpz_t(), pk.p.get_mpz_t());

            // D_ij = g^alpha * h^beta with fresh alpha, beta: a uniformly
            // random group element that commits to nothing in particular.
            mpz_class alpha_ij = getRandomExponent(pk.q);
            mpz_class beta_ij = getRandomExponent(pk.q);
            mpz_class d_ij;
            mpz_powm(d_ij.get_mpz_t(), pk.g.get_mpz_t(), alpha_ij.get_mpz_t(), pk.p.get_mpz_t());
            mpz_class h_beta;
            mpz_powm(h_beta.get_mpz_t(), pk.h.get_mpz_t(), beta_ij.get_mpz_t(), pk.p.get_mpz_t());
            d_ij = modMul(d_ij, h_beta, pk.p);
            proof.D[i][j] = d_ij;
            secureClearMpz(alpha_ij);
            secureClearMpz(beta_ij);
        }
    }
    return S_matrix;
}

mpz_class BayerGrothShuffle::computeChallenge(
    const PublicKey& pk,
    const std::vector<Ciphertext>& input,
    const std::vector<Ciphertext>& output,
    const std::vector<size_t>& permutation,
    const ShuffleProof& proof) const {

    if (pk.q <= ONE) {
        throw std::invalid_argument("Public key subgroup order q must be greater than 1 for the challenge");
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;

    EvpMdCtx evpCtx;
    if (EVP_DigestInit_ex(evpCtx.get(), EVP_sha512(), nullptr) != 1) {
        throw std::runtime_error("Failed to initialize EVP digest context");
    }

    unsigned char domain_sep = 0x01;
    if (EVP_DigestUpdate(evpCtx.get(), &domain_sep, sizeof(domain_sep)) != 1 ||
        EVP_DigestUpdate(evpCtx.get(), PROTOCOL_ID, std::strlen(PROTOCOL_ID)) != 1) {
        throw std::runtime_error("Failed to update EVP digest");
    }

    size_t n = proof.A.size();
    digestSizeT(evpCtx.get(), n);

    hashMpzToDigest(evpCtx.get(), pk.g);
    hashMpzToDigest(evpCtx.get(), pk.h);
    hashMpzToDigest(evpCtx.get(), pk.q);
    hashMpzToDigest(evpCtx.get(), pk.p);

    for (size_t i = 0; i < proof.A.size(); ++i) {
        digestSizeT(evpCtx.get(), proof.A[i].size());
        for (size_t j = 0; j < proof.A[i].size(); ++j) {
            hashMpzToDigest(evpCtx.get(), proof.A[i][j]);
        }
    }

    // Hash the outer size of B and D as well as their rows: otherwise an
    // extra empty row is invisible to the transcript.
    digestSizeT(evpCtx.get(), proof.B.size());
    for (size_t i = 0; i < proof.B.size(); ++i) {
        digestSizeT(evpCtx.get(), proof.B[i].size());
        for (size_t j = 0; j < proof.B[i].size(); ++j) {
            hashMpzToDigest(evpCtx.get(), proof.B[i][j]);
        }
    }

    digestSizeT(evpCtx.get(), proof.D.size());
    for (size_t i = 0; i < proof.D.size(); ++i) {
        digestSizeT(evpCtx.get(), proof.D[i].size());
        for (size_t j = 0; j < proof.D[i].size(); ++j) {
            hashMpzToDigest(evpCtx.get(), proof.D[i][j]);
        }
    }

    size_t perm_size = permutation.size();
    digestSizeT(evpCtx.get(), perm_size);
    for (size_t i = 0; i < perm_size; ++i) {
        digestSizeT(evpCtx.get(), permutation[i]);
    }

    size_t input_size = input.size();
    digestSizeT(evpCtx.get(), input_size);

    for (const auto& ct : input) {
        hashMpzToDigest(evpCtx.get(), ct.a);
        hashMpzToDigest(evpCtx.get(), ct.b);
    }

    size_t output_size = output.size();
    digestSizeT(evpCtx.get(), output_size);

    for (const auto& ct : output) {
        hashMpzToDigest(evpCtx.get(), ct.a);
        hashMpzToDigest(evpCtx.get(), ct.b);
    }

    if (EVP_DigestFinal_ex(evpCtx.get(), hash, &hash_len) != 1) {
        throw std::runtime_error("Failed to finalize EVP digest");
    }

    static constexpr unsigned int TRUNCATED_HASH_LEN = 64;
    if (hash_len < TRUNCATED_HASH_LEN) {
        throw std::runtime_error("Hash output too short for secure challenge");
    }

    mpz_class challenge = ZERO;
    for (unsigned int i = 0; i < TRUNCATED_HASH_LEN; ++i) {
        challenge = challenge * 256 + hash[i];
    }

    OPENSSL_cleanse(hash, TRUNCATED_HASH_LEN);

    return challenge % pk.q;
}

void BayerGrothShuffle::computeResponses(
    const PublicKey& pk,
    const std::vector<std::vector<mpz_class>>& S_matrix,
    const std::vector<mpz_class>& inputRand,
    const std::vector<mpz_class>& outputRand,
    const std::vector<size_t>& permutation,
    const mpz_class& challenge,
    ShuffleProof& proof) {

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

    std::vector<int> inv_perm(n);
    for (size_t j = 0; j < n; ++j) {
        inv_perm[permutation[j]] = j;
    }

    std::vector<mpz_class> row_sum(n, ZERO);
    std::vector<mpz_class> col_sum(n, ZERO);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            row_sum[i] = modAdd(row_sum[i], S_matrix[i][j], pk.q);
            col_sum[j] = modAdd(col_sum[j], S_matrix[i][j], pk.q);
        }
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term = modMul(inputRand[permutation[i]], challenge, pk.q);
        proof.z1[i] = modAdd(outputRand[i], term, pk.q);
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term = modMul(row_sum[i], challenge, pk.q);
        proof.z2[i] = modAdd(inputRand[i], term, pk.q);
    }

    for (size_t i = 0; i < n; ++i) {
        proof.z3[i] = S_matrix[i][permutation[i]];
    }

    for (size_t i = 0; i < n; ++i) {
        proof.z4[i] = S_matrix[inv_perm[i]][i];
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class term_row = modMul(row_sum[i], challenge, pk.q);
        mpz_class term_col = modMul(col_sum[i], challenge, pk.q);

        proof.z5[i] = term_row;
        proof.z6[i] = term_col;
        proof.z7[i] = term_col;
        proof.z8[i] = term_row;
    }

    mpz_class sum_all_s = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_all_s = modAdd(sum_all_s, row_sum[i], pk.q);
    }

    mpz_class sum_s_c = modMul(sum_all_s, challenge, pk.q);

    proof.z9 = sum_s_c;
    proof.z10 = sum_s_c;

    mpz_class prod_d = ONE;
    for (size_t i = 0; i < n; ++i) {
        prod_d = modMul(prod_d, proof.D[i][permutation[i]], pk.p);
    }
    proof.d = prod_d;
}

std::vector<Ciphertext> BayerGrothShuffle::shuffle(
    const PublicKey& pk,
    const std::vector<Ciphertext>& input,
    const std::vector<mpz_class>& randomness,
    const std::vector<size_t>& permutation,
    ShuffleProof& proof) {

    if (!isValidPublicKey(pk)) {
        throw std::invalid_argument("Invalid public key");
    }

    size_t n = input.size();

    if (n == 0) {
        throw std::invalid_argument("Input array cannot be empty");
    }
    if (n > MAX_SHUFFLE_SIZE) {
        throw std::invalid_argument("Shuffle size exceeds maximum allowed (" + std::to_string(MAX_SHUFFLE_SIZE) + ")");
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
        if (!isValidElement(input[i].a, pk.p) || !isValidElement(input[i].b, pk.p)) {
            throw std::invalid_argument("Input ciphertext components must be in range [1, p)");
        }
        if (randomness[i] < ZERO || randomness[i] >= pk.q) {
            throw std::invalid_argument("Re-encryption randomness must be in range [0, q)");
        }
    }

    std::vector<mpz_class> outputRand(n);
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
        const mpz_class total_rand = modAdd(randomness[src], outputRand[i], pk.q);
        Ciphertext ct = reEncryptUnchecked(pk, input[src], total_rand);
        output[i] = std::move(ct);
    }

    // S is a local secret: clear it when this scope exits.
    std::vector<std::vector<mpz_class>> S_matrix = generateCommitments(pk, permutation, proof);
    mpz_class challenge = computeChallenge(pk, input, output, permutation, proof);

    mpz_class sum_output_rand = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_output_rand = modAdd(sum_output_rand, outputRand[i], pk.q);
    }
    mpz_class sum_input_rand = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_input_rand = modAdd(sum_input_rand, randomness[i], pk.q);
    }
    mpz_class expected_sum_z1 = modAdd(sum_output_rand, modMul(challenge, sum_input_rand, pk.q), pk.q);

    computeResponses(pk, S_matrix, randomness, outputRand, permutation, challenge, proof);

    for (auto& row : S_matrix) {
        for (auto& val : row) {
            secureClearMpz(val);
        }
    }
    S_matrix.clear();

    mpz_class sum_z1 = ZERO;
    for (size_t i = 1; i < n; ++i) {
        sum_z1 = modAdd(sum_z1, proof.z1[i], pk.q);
    }
    proof.z1[0] = modSub(expected_sum_z1, sum_z1, pk.q);
    sum_z1 = modAdd(sum_z1, proof.z1[0], pk.q);

    // sum_z1 == expected_sum_z1 by construction; using the accumulated sum
    // avoids a redundant modAdd/modSub round-trip.
    proof.t = modExp(pk.g, sum_z1, pk.p);
    proof.u = modExp(pk.h, sum_z1, pk.p);

    return output;
}

bool BayerGrothShuffle::verifyEquations(
    const PublicKey& pk,
    const std::vector<Ciphertext>& input,
    const std::vector<Ciphertext>& output,
    const std::vector<size_t>& permutation,
    const ShuffleProof& proof,
    const mpz_class& challenge) const {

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

    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            if (!isValidElement(proof.A[i][j], pk.p) ||
                !isValidElement(proof.B[i][j], pk.p) ||
                !isValidElement(proof.D[i][j], pk.p)) {
                return false;
            }
        }
    }

    if (proof.z1.size() != n || proof.z2.size() != n ||
        proof.z3.size() != n || proof.z4.size() != n ||
        proof.z5.size() != n || proof.z6.size() != n ||
        proof.z7.size() != n || proof.z8.size() != n) {
        return false;
    }

    for (size_t i = 0; i < n; ++i) {
        if (proof.z1[i] < ZERO || proof.z1[i] >= pk.q ||
            proof.z2[i] < ZERO || proof.z2[i] >= pk.q ||
            proof.z3[i] < ZERO || proof.z3[i] >= pk.q ||
            proof.z4[i] < ZERO || proof.z4[i] >= pk.q ||
            proof.z5[i] < ZERO || proof.z5[i] >= pk.q ||
            proof.z6[i] < ZERO || proof.z6[i] >= pk.q ||
            proof.z7[i] < ZERO || proof.z7[i] >= pk.q ||
            proof.z8[i] < ZERO || proof.z8[i] >= pk.q) {
            return false;
        }
    }

    if (proof.z9 < ZERO || proof.z9 >= pk.q ||
        proof.z10 < ZERO || proof.z10 >= pk.q ||
        !isValidElement(proof.t, pk.p) || !isValidElement(proof.u, pk.p) ||
        !isValidElement(proof.d, pk.p)) {
        return false;
    }

    // A and B must commit to the same exponent matrix. The row, column and
    // total responses derived from A must therefore match those derived from
    // B; otherwise a cheating prover could commit A and B independently.
    for (size_t i = 0; i < n; ++i) {
        if (!constantTimeEquals(proof.z5[i], proof.z8[i]) ||
            !constantTimeEquals(proof.z6[i], proof.z7[i])) {
            return false;
        }
    }
    if (!constantTimeEquals(proof.z9, proof.z10)) {
        return false;
    }

    // Permutation size/bijection was already checked in verify() before
    // hashing; verifyEquations assumes it holds.

    mpz_class sum_z1 = ZERO;
    for (size_t i = 0; i < n; ++i) {
        sum_z1 = modAdd(sum_z1, proof.z1[i], pk.q);
    }

    mpz_class g_sum_z1 = modExp(pk.g, sum_z1, pk.p);
    if (!constantTimeEquals(g_sum_z1, proof.t)) {
        return false;
    }

    mpz_class h_sum_z1 = modExp(pk.h, sum_z1, pk.p);
    if (!constantTimeEquals(h_sum_z1, proof.u)) {
        return false;
    }

    for (size_t i = 0; i < n; ++i) {
        if (!isValidElement(input[i].a, pk.p) || !isValidElement(input[i].b, pk.p) ||
            !isValidElement(output[i].a, pk.p) || !isValidElement(output[i].b, pk.p)) {
            return false;
        }
    }

    for (size_t i = 0; i < n; ++i) {
        const size_t src = permutation[i];
        const mpz_class input_rand = modSub(proof.z2[src], proof.z5[src], pk.q);
        const mpz_class output_rand = modSub(
            proof.z1[i], modMul(challenge, input_rand, pk.q), pk.q);
        const mpz_class exponent = modAdd(input_rand, output_rand, pk.q);

        const mpz_class expected_a = modMul(
            input[src].a, modExp(pk.g, exponent, pk.p), pk.p);
        const mpz_class expected_b = modMul(
            input[src].b, modExp(pk.h, exponent, pk.p), pk.p);
        if (!constantTimeEquals(expected_a, output[i].a) ||
            !constantTimeEquals(expected_b, output[i].b)) {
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
        sum_z2 = modAdd(sum_z2, proof.z2[i], pk.q);
    }
    mpz_class reencryption_exponent = modMul(
        modSub(challenge, ONE, pk.q), modSub(sum_z2, proof.z9, pk.q), pk.q);

    mpz_class input_a_inverse = modInv(input_a_product, pk.p);
    mpz_class expected_t = modMul(output_a_product, input_a_inverse, pk.p);
    expected_t = modMul(expected_t, modExp(pk.g, reencryption_exponent, pk.p), pk.p);
    if (!constantTimeEquals(expected_t, proof.t)) {
        return false;
    }

    mpz_class input_b_inverse = modInv(input_b_product, pk.p);
    mpz_class expected_u = modMul(output_b_product, input_b_inverse, pk.p);
    expected_u = modMul(expected_u, modExp(pk.h, reencryption_exponent, pk.p), pk.p);
    if (!constantTimeEquals(expected_u, proof.u)) {
        return false;
    }

    std::vector<int> inv_perm(n);
    for (size_t j = 0; j < n; ++j) {
        inv_perm[permutation[j]] = j;
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class g_z3 = modExp(pk.g, proof.z3[i], pk.p);
        if (!constantTimeEquals(g_z3, proof.A[i][permutation[i]])) {
            return false;
        }

        mpz_class h_z3 = modExp(pk.h, proof.z3[i], pk.p);
        if (!constantTimeEquals(h_z3, proof.B[i][permutation[i]])) {
            return false;
        }

        mpz_class g_z4 = modExp(pk.g, proof.z4[i], pk.p);
        if (!constantTimeEquals(g_z4, proof.A[inv_perm[i]][i])) {
            return false;
        }

        mpz_class h_z4 = modExp(pk.h, proof.z4[i], pk.p);
        if (!constantTimeEquals(h_z4, proof.B[inv_perm[i]][i])) {
            return false;
        }
    }

    // Precompute A^c and B^c once (2n^2 powms) instead of exponentiating
    // every entry twice (row pass + column pass, 4n^2 powms). The total
    // products below are the running products of these precomputed values.
    std::vector<std::vector<mpz_class>> A_pow(n, std::vector<mpz_class>(n));
    std::vector<std::vector<mpz_class>> B_pow(n, std::vector<mpz_class>(n));
    mpz_class prod_A_all = ONE;
    mpz_class prod_B_all = ONE;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            A_pow[i][j] = modExp(proof.A[i][j], challenge, pk.p);
            B_pow[i][j] = modExp(proof.B[i][j], challenge, pk.p);
            prod_A_all = modMul(prod_A_all, A_pow[i][j], pk.p);
            prod_B_all = modMul(prod_B_all, B_pow[i][j], pk.p);
        }
    }

    for (size_t i = 0; i < n; ++i) {
        mpz_class prod_A_row_c = ONE;
        mpz_class prod_B_row_c = ONE;
        mpz_class prod_A_col_c = ONE;
        mpz_class prod_B_col_c = ONE;
        for (size_t j = 0; j < n; ++j) {
            prod_A_row_c = modMul(prod_A_row_c, A_pow[i][j], pk.p);
            prod_B_row_c = modMul(prod_B_row_c, B_pow[i][j], pk.p);
            prod_A_col_c = modMul(prod_A_col_c, A_pow[j][i], pk.p);
            prod_B_col_c = modMul(prod_B_col_c, B_pow[j][i], pk.p);
        }

        if (!constantTimeEquals(modExp(pk.g, proof.z5[i], pk.p), prod_A_row_c)) {
            return false;
        }
        if (!constantTimeEquals(modExp(pk.h, proof.z6[i], pk.p), prod_B_col_c)) {
            return false;
        }
        if (!constantTimeEquals(modExp(pk.g, proof.z7[i], pk.p), prod_A_col_c)) {
            return false;
        }
        if (!constantTimeEquals(modExp(pk.h, proof.z8[i], pk.p), prod_B_row_c)) {
            return false;
        }
    }

    if (!constantTimeEquals(modExp(pk.g, proof.z9, pk.p), prod_A_all) ||
        !constantTimeEquals(modExp(pk.h, proof.z10, pk.p), prod_B_all)) {
        return false;
    }

    mpz_class expected_d = ONE;
    for (size_t i = 0; i < n; ++i) {
        expected_d = modMul(expected_d, proof.D[i][permutation[i]], pk.p);
    }
    if (!constantTimeEquals(proof.d, expected_d)) {
        return false;
    }

    return true;
}

bool BayerGrothShuffle::verify(
    const PublicKey& pk,
    const std::vector<Ciphertext>& input,
    const std::vector<Ciphertext>& output,
    const std::vector<size_t>& permutation,
    const ShuffleProof& proof) const noexcept {

    if (!isValidPublicKey(pk)) {
        return false;
    }

    if (input.size() != output.size()) {
        return false;
    }

    if (input.empty()) {
        return false;
    }

    // Mirror shuffle()'s cap so a hostile proof cannot force verification
    // work (and memory for A_pow/B_pow) far beyond what shuffle() produces.
    if (input.size() > MAX_SHUFFLE_SIZE) {
        return false;
    }

    if (proof.A.empty() || proof.B.empty() || proof.D.empty() ||
        proof.z1.empty() || proof.z5.empty() || permutation.empty()) {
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
    {
        std::vector<bool> seen(n, false);
        for (size_t p : permutation) {
            if (p >= n || seen[p]) {
                return false;
            }
            seen[p] = true;
        }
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

mpz_class BayerGrothShuffle::modExp(const mpz_class& base, const mpz_class& exp, const mpz_class& mod) noexcept {
    if (exp < ZERO || base < ZERO || mod <= ZERO) {
        return mpz_class(0);
    }
    mpz_class result;
    mpz_powm(result.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return result;
}

mpz_class BayerGrothShuffle::modInv(const mpz_class& a, const mpz_class& mod) noexcept(false) {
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

mpz_class BayerGrothShuffle::modAdd(const mpz_class& a, const mpz_class& b, const mpz_class& mod) noexcept {
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    mpz_class result = a + b;
    result %= mod;
    if (result < 0) result += mod;
    return result;
}

mpz_class BayerGrothShuffle::modSub(const mpz_class& a, const mpz_class& b, const mpz_class& mod) noexcept {
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    mpz_class result = a - b;
    result %= mod;
    if (result < 0) result += mod;
    return result;
}

mpz_class BayerGrothShuffle::modMul(const mpz_class& a, const mpz_class& b, const mpz_class& mod) noexcept {
    if (mod <= ZERO) {
        return mpz_class(0);
    }
    mpz_class result = a * b;
    result %= mod;
    if (result < 0) result += mod;
    return result;
}

mpz_class BayerGrothShuffle::modDiv(const mpz_class& a, const mpz_class& b, const mpz_class& mod) noexcept(false) {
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

size_t estimateProofSize(const ShuffleProof& proof) noexcept {
    size_t size = 0;
    for (const auto& row : proof.A) {
        for (const auto& val : row) size += serializedMpzSize(val);
    }
    for (const auto& row : proof.B) {
        for (const auto& val : row) size += serializedMpzSize(val);
    }
    for (const auto& row : proof.D) {
        for (const auto& val : row) size += serializedMpzSize(val);
    }
    for (const auto& val : proof.z1) size += serializedMpzSize(val);
    for (const auto& val : proof.z2) size += serializedMpzSize(val);
    for (const auto& val : proof.z3) size += serializedMpzSize(val);
    for (const auto& val : proof.z4) size += serializedMpzSize(val);
    for (const auto& val : proof.z5) size += serializedMpzSize(val);
    for (const auto& val : proof.z6) size += serializedMpzSize(val);
    for (const auto& val : proof.z7) size += serializedMpzSize(val);
    for (const auto& val : proof.z8) size += serializedMpzSize(val);
    size += serializedMpzSize(proof.z9);
    size += serializedMpzSize(proof.z10);
    size += serializedMpzSize(proof.t);
    size += serializedMpzSize(proof.u);
    size += serializedMpzSize(proof.d);
    return size;
}

size_t estimateCiphertextSize(const Ciphertext& ct) noexcept {
    return serializedMpzSize(ct.a) + serializedMpzSize(ct.b);
}

} // namespace BayerGroth
