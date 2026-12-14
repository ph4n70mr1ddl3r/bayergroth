#ifndef BAYER_GROTH_SHUFFLE_H
#define BAYER_GROTH_SHUFFLE_H

#include <cstddef>
#include <gmpxx.h>
#include <random>
#include <vector>

namespace BayerGroth {

struct PublicKey {
    mpz_class g;
    mpz_class h;
    mpz_class q;
    mpz_class p;
};

struct KeyPair {
    PublicKey pk;
    mpz_class sk;

    KeyPair() = default;
    KeyPair(const KeyPair &) = delete;
    KeyPair &operator=(const KeyPair &) = delete;
    KeyPair(KeyPair &&other) noexcept;
    KeyPair &operator=(KeyPair &&other) noexcept;

    // Defined in bayer_groth_shuffle.cpp (see secureClearMpz) so the header
    // does not pull in crypto_utils.h. Clears sk so it is not left in heap
    // memory when the key pair is destroyed. Move operations clear the
    // source's sk (default mpz_class move would leave a copy behind).
    ~KeyPair();
};

struct Ciphertext {
    mpz_class a;
    mpz_class b;
};

// A shuffle proof intentionally does NOT carry the permutation: publishing
// it would reveal exactly what the shuffle is meant to hide. The verifier
// supplies the permutation it wants checked (verify() takes it explicitly).
struct ShuffleProof {
    std::vector<std::vector<mpz_class>> A;
    std::vector<std::vector<mpz_class>> B;
    std::vector<std::vector<mpz_class>> D;
    std::vector<mpz_class> z1;
    std::vector<mpz_class> z2;
    std::vector<mpz_class> z3;
    std::vector<mpz_class> z4;
    std::vector<mpz_class> z5;
    std::vector<mpz_class> z6;
    std::vector<mpz_class> z7;
    std::vector<mpz_class> z8;
    mpz_class z9;
    mpz_class z10;
    mpz_class t;
    mpz_class u;
    mpz_class d;

    ShuffleProof() = default;
    ShuffleProof(const ShuffleProof &) = default;
    ShuffleProof &operator=(const ShuffleProof &) = default;
    ShuffleProof(ShuffleProof &&) noexcept = default;
    ShuffleProof &operator=(ShuffleProof &&) noexcept = default;
};

class BayerGrothShuffle {
  public:
    // securityParam (256..4096) sizes generated keys. Externally supplied
    // public keys are likewise rejected when p has fewer than 256 bits (so a
    // toy group with a trivial discrete logarithm cannot be substituted for
    // a generated key) or more than 16384 bits (so validation cost stays
    // bounded); larger keys within the cap remain accepted regardless of
    // this instance's parameter.
    explicit BayerGrothShuffle(int securityParam = 256);
    ~BayerGrothShuffle() noexcept;

    [[nodiscard]] KeyPair generateKeyPair() noexcept(false);
    // Message domain is [1, p); anything else throws std::invalid_argument.
    [[nodiscard]] Ciphertext encrypt(const PublicKey &pk, const mpz_class &message) noexcept(false);
    // r domain is [0, q). ct.a must be in the order-q subgroup; ct.b only in
    // [1, p) (it carries the message, which need not be a subgroup member).
    [[nodiscard]] Ciphertext reEncrypt(const PublicKey &pk, const Ciphertext &ct,
                                       const mpz_class &r) noexcept(false);
    [[nodiscard]] mpz_class decrypt(const PublicKey &pk, const mpz_class &sk,
                                    const Ciphertext &ct) const noexcept(false);

    // randomness[i] domain is [0, q); input a-components must be in the
    // order-q subgroup. Throws std::invalid_argument on any violation.
    [[nodiscard]] std::vector<Ciphertext> shuffle(const PublicKey &pk,
                                                  const std::vector<Ciphertext> &input,
                                                  const std::vector<mpz_class> &randomness,
                                                  const std::vector<size_t> &permutation,
                                                  ShuffleProof &proof) noexcept(false);

    [[nodiscard]] bool verify(const PublicKey &pk, const std::vector<Ciphertext> &input,
                              const std::vector<Ciphertext> &output,
                              const std::vector<size_t> &permutation,
                              const ShuffleProof &proof) const noexcept;

    // Raw Fiat-Shamir transcript hash. Deliberately performs NO key-size or
    // shape validation (only q > 1 is required) so tests and forgery
    // experiments can drive it with toy keys and ragged proofs; verify()
    // validates the key and every proof dimension before calling it
    // internally. Do not treat a direct call's result as evidence that the
    // supplied key/proof is well formed -- use verify() for that.
    [[nodiscard]] mpz_class computeChallenge(const PublicKey &pk,
                                             const std::vector<Ciphertext> &input,
                                             const std::vector<Ciphertext> &output,
                                             const std::vector<size_t> &permutation,
                                             const ShuffleProof &proof) const noexcept(false);

    // All mod* helpers return the canonical residue in [0, mod). A
    // non-positive modulus (or, for modExp, a negative exponent) yields 0
    // instead of trapping; modInv/modDiv throw instead.
    [[nodiscard]] static mpz_class modExp(const mpz_class &base, const mpz_class &exp,
                                          const mpz_class &mod) noexcept;
    [[nodiscard]] static mpz_class modInv(const mpz_class &a, const mpz_class &mod) noexcept(false);
    [[nodiscard]] static mpz_class modAdd(const mpz_class &a, const mpz_class &b,
                                          const mpz_class &mod) noexcept;
    [[nodiscard]] static mpz_class modSub(const mpz_class &a, const mpz_class &b,
                                          const mpz_class &mod) noexcept;
    [[nodiscard]] static mpz_class modMul(const mpz_class &a, const mpz_class &b,
                                          const mpz_class &mod) noexcept;
    [[nodiscard]] static mpz_class modDiv(const mpz_class &a, const mpz_class &b,
                                          const mpz_class &mod) noexcept(false);

    // Uniform draw from [0, limit). limit == 1 returns 0 (the only value);
    // a non-positive limit throws std::invalid_argument rather than
    // returning a deterministic 0 as if it were random.
    [[nodiscard]] static mpz_class getSecureRandom(const mpz_class &limit) noexcept(false);
    [[nodiscard]] mpz_class generateRandomNumber(const mpz_class &limit) noexcept(false);
    // Returns a permutation of [0, n). Throws std::invalid_argument when
    // n exceeds INT_MAX (the result could not index safely downstream)
    // rather than silently returning an empty vector.
    [[nodiscard]] static std::vector<size_t> generatePermutation(
        size_t n, std::mt19937_64 &rng) noexcept(false);

    [[nodiscard]] static bool constantTimeEquals(const mpz_class &a, const mpz_class &b) noexcept;
    [[nodiscard]] static bool constantTimeEquals(const unsigned char *a, size_t a_len,
                                                 const unsigned char *b, size_t b_len) noexcept;

  private:
    int securityParam;

    // Memoized result of the last isValidPublicKey() call. Validation costs
    // two 100-round Miller-Rabin tests plus several exponentiations, and hot
    // paths (encrypting a deck, verifying proofs) repeat it for the same key
    // dozens of times. The cache holds at most one key; a different key
    // simply revalidates and replaces it. mutable because verify() is const.
    // Not thread-safe: sharing one instance across threads for concurrent
    // validation races on the cache (per-instance use remains the contract).
    mutable bool hasValidatedKey = false;
    mutable PublicKey validatedKey;
    [[nodiscard]] bool isValidPublicKeyCached(const PublicKey &pk) const noexcept;

    [[nodiscard]] static mpz_class getRandomExponent(const mpz_class &q);

    // Re-encryption without the isValidPublicKey / range checks: callers that
    // have already validated pk (and, for ciphertexts, on the first pass)
    // use this to avoid redoing two 100-round Miller-Rabin tests per element.
    [[nodiscard]] static Ciphertext reEncryptUnchecked(const PublicKey &pk, const Ciphertext &ct,
                                                       const mpz_class &r);

    // Builds the n x n A/B/D matrices into `proof` and fills the caller's
    // secret exponent matrix S (kept out of a member rather than in shared
    // instance state, so the secret matrix itself is not a cross-call
    // hazard). Taking S as an out-parameter lets the caller guard it from
    // the first draw, so a throw part-way through generation still wipes
    // the partially filled exponents instead of leaving them in freed heap
    // memory. (This does not make shuffle() thread-safe on one instance:
    // the public-key validation cache is still shared mutable state -- see
    // the cache comment below.)
    void generateCommitments(const PublicKey &pk, size_t n, ShuffleProof &proof,
                             std::vector<std::vector<mpz_class>> &S_matrix);

    void computeResponses(const PublicKey &pk, const std::vector<std::vector<mpz_class>> &S_matrix,
                          const std::vector<mpz_class> &inputRand,
                          const std::vector<mpz_class> &outputRand,
                          const std::vector<size_t> &permutation, const mpz_class &challenge,
                          ShuffleProof &proof);

    [[nodiscard]] bool verifyEquations(const PublicKey &pk, const std::vector<Ciphertext> &input,
                                       const std::vector<Ciphertext> &output,
                                       const std::vector<size_t> &permutation,
                                       const ShuffleProof &proof, const mpz_class &challenge) const
        noexcept(false);

    // ctx is an EVP_MD_CTX* (opaque here; the header does not pull in
    // <openssl/evp.h>). The .cpp casts it back.
    static void hashMpzToDigest(void *ctx, const mpz_class &value);
    [[nodiscard]] static bool isValidPublicKey(const PublicKey &pk) noexcept;
    [[nodiscard]] static bool isSafePrime(const mpz_class &p, const mpz_class &q) noexcept;
};

// Sums of the byte lengths of the components' magnitudes; a zero component
// contributes 0 bytes (its magnitude serializes to nothing).
[[nodiscard]] size_t estimateProofSize(const ShuffleProof &proof) noexcept;
[[nodiscard]] size_t estimateCiphertextSize(const Ciphertext &ct) noexcept;

} // namespace BayerGroth

#endif // BAYER_GROTH_SHUFFLE_H
