#include "bayer_groth_shuffle.h"
#include <gmp.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template <typename F>
bool throwsInvalidArgument(F&& f) {
    try {
        f();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

// Builds a structurally valid ElGamal key under the safe prime p = 2q + 1:
// g = 4 is a quadratic residue (hence in the order-q subgroup, and != 1 for
// p > 3, so it has order q), h = g^3 corresponds to secret key 3. Everything
// about the key is well formed -- only its size is at issue.
PublicKey makeKey(const mpz_class& p, const mpz_class& q) {
    PublicKey pk;
    pk.p = p;
    pk.q = q;
    pk.g = mpz_class(4);
    pk.h = BayerGrothShuffle::modExp(pk.g, mpz_class(3), p);
    return pk;
}

// Ciphertext for message 5 with randomness 2, built with the unvalidated
// static helpers so the test does not depend on the entry point under test.
Ciphertext makeCiphertext(const PublicKey& pk) {
    Ciphertext ct;
    ct.a = BayerGrothShuffle::modExp(pk.g, mpz_class(2), pk.p);
    ct.b = BayerGrothShuffle::modMul(
        mpz_class(5), BayerGrothShuffle::modExp(pk.h, mpz_class(2), pk.p), pk.p);
    return ct;
}

bool structurallyValid(const PublicKey& pk) {
    return pk.p == 2 * pk.q + 1 &&
           mpz_probab_prime_p(pk.p.get_mpz_t(), 25) != 0 &&
           mpz_probab_prime_p(pk.q.get_mpz_t(), 25) != 0 &&
           BayerGrothShuffle::modExp(pk.g, pk.q, pk.p) == mpz_class(1) &&
           BayerGrothShuffle::modExp(pk.h, pk.q, pk.p) == mpz_class(1) &&
           pk.g != pk.h;
}

// Finds a safe prime with a 255-bit p (254-bit q): one bit below the floor.
PublicKey makeJustBelowFloorKey() {
    mpz_class q;
    mpz_setbit(q.get_mpz_t(), 253); // q in [2^253, 2^254)
    mpz_setbit(q.get_mpz_t(), 0);
    for (int attempt = 0; attempt < 100000; ++attempt) {
        mpz_nextprime(q.get_mpz_t(), q.get_mpz_t());
        if (mpz_sizeinbase(q.get_mpz_t(), 2) != 254) {
            continue;
        }
        const mpz_class p = 2 * q + 1;
        if (mpz_sizeinbase(p.get_mpz_t(), 2) == 255 &&
            mpz_probab_prime_p(p.get_mpz_t(), 25) != 0) {
            return makeKey(p, q);
        }
    }
    throw std::runtime_error("failed to construct 255-bit safe prime for test");
}

bool checkWeakKeyRejected(BayerGrothShuffle& shuffler, const PublicKey& pk,
                          const char* label) {
    const Ciphertext ct = makeCiphertext(pk);
    const std::string prefix = label;

    bool ok = true;
    ok &= check(throwsInvalidArgument([&] { (void)shuffler.encrypt(pk, mpz_class(5)); }),
                (prefix + ": encrypt rejects the below-floor key").c_str());
    ok &= check(throwsInvalidArgument([&] { (void)shuffler.decrypt(pk, mpz_class(3), ct); }),
                (prefix + ": decrypt rejects the below-floor key").c_str());
    ok &= check(throwsInvalidArgument([&] { (void)shuffler.reEncrypt(pk, ct, mpz_class(2)); }),
                (prefix + ": reEncrypt rejects the below-floor key").c_str());
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void)shuffler.shuffle(pk, {ct}, {mpz_class(2)}, {0}, proof);
                }),
                (prefix + ": shuffle rejects the below-floor key").c_str());
    ShuffleProof proof;
    ok &= check(!shuffler.verify(pk, {ct}, {ct}, {0}, proof),
                (prefix + ": verify rejects the below-floor key").c_str());
    return ok;
}

} // namespace

int main() {
    bool ok = true;

    BayerGrothShuffle shuffler(256);

    // The constructor refuses security parameters below 256 bits, but
    // isValidPublicKey() never checked the size of a supplied key: a
    // structurally valid safe-prime key of any size -- down to a toy
    // 23-bit prime whose discrete logarithms are trivial -- was accepted
    // by encrypt/decrypt/reEncrypt/shuffle/verify on a 256-bit instance.
    // In a group that small anyone can solve for the secret key and forge
    // shuffle proofs, so key validation must enforce the same floor the
    // constructor enforces for generated keys.
    {
        const PublicKey toy = makeKey(mpz_class(23), mpz_class(11));
        ok &= check(structurallyValid(toy),
                    "setup: toy key (p=23, q=11) is a well-formed safe-prime key");
        ok &= checkWeakKeyRejected(shuffler, toy, "toy 23-bit key");
    }
    {
        const PublicKey below = makeJustBelowFloorKey();
        ok &= check(structurallyValid(below),
                    "setup: 255-bit key is a well-formed safe-prime key");
        ok &= check(mpz_sizeinbase(below.p.get_mpz_t(), 2) == 255,
                    "setup: key is exactly one bit below the 256-bit floor");
        ok &= checkWeakKeyRejected(shuffler, below, "255-bit key");
    }

    // The floor is a minimum, not an exact match to this instance's
    // parameter: a larger (512-bit) key remains usable by a default
    // 256-bit instance, as before.
    {
        BayerGrothShuffle shuffler512(512);
        const KeyPair key512 = shuffler512.generateKeyPair();
        const Ciphertext ct = shuffler.encrypt(key512.pk, mpz_class(42));
        ok &= check(shuffler.decrypt(key512.pk, key512.sk, ct) == mpz_class(42),
                    "512-bit key is still accepted by a 256-bit instance");
    }

    std::cout << (ok ? "All weak-public-key tests passed"
                     : "Weak-public-key tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
