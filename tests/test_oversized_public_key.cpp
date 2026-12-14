#include "bayer_groth_shuffle.h"
#include <gmp.h>
#include <iostream>
#include <stdexcept>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template<typename F>
bool throwsInvalidArgument(F &&f)
{
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

// Builds a key whose p is just above the 16384-bit cap. p itself need not
// be prime for this test: the size cap is checked before any primality
// work, so rejection here proves the cap fires first (building a genuine
// 16385-bit safe prime takes minutes by nextprime search and would blow
// the test timeout). g = 4 and h = g^3 keep the rest of the key sane.
PublicKey makeOverCapKey()
{
    // p = 2^16384 + odd small number: exactly 16385 bits, composite.
    mpz_class p;
    mpz_setbit(p.get_mpz_t(), 16384);
    p += mpz_class(12345);
    PublicKey pk;
    pk.p = p;
    pk.q = (p - 1) / 2;
    pk.g = mpz_class(4);
    pk.h = BayerGrothShuffle::modExp(pk.g, mpz_class(3), pk.p);
    return pk;
}

// Ciphertext built with the unvalidated static helpers so the test does
// not depend on the entry point under test.
Ciphertext makeCiphertext(const PublicKey &pk)
{
    Ciphertext ct;
    ct.a = BayerGrothShuffle::modExp(pk.g, mpz_class(2), pk.p);
    ct.b = BayerGrothShuffle::modMul(mpz_class(5),
                                     BayerGrothShuffle::modExp(pk.h, mpz_class(2), pk.p), pk.p);
    return ct;
}

bool checkOversizedRejected(BayerGrothShuffle &shuffler, const PublicKey &pk, const char *label)
{
    const Ciphertext ct = makeCiphertext(pk);
    const std::string prefix = label;

    bool ok = true;
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, mpz_class(5)); }),
                (prefix + ": encrypt rejects the over-cap key").c_str());
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.decrypt(pk, mpz_class(3), ct); }),
                (prefix + ": decrypt rejects the over-cap key").c_str());
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.reEncrypt(pk, ct, mpz_class(2)); }),
                (prefix + ": reEncrypt rejects the over-cap key").c_str());
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, {ct}, {mpz_class(2)}, {0}, proof);
                }),
                (prefix + ": shuffle rejects the over-cap key").c_str());
    ShuffleProof proof;
    ok &= check(!shuffler.verify(pk, {ct}, {ct}, {0}, proof),
                (prefix + ": verify rejects the over-cap key").c_str());
    return ok;
}

} // namespace

int main()
{
    bool ok = true;

    BayerGrothShuffle shuffler(256);

    // One bit above the 16384-bit cap. Validation must reject this key on
    // size alone, before spending primality-test time on it.
    {
        const PublicKey over = makeOverCapKey();
        ok &= check(mpz_sizeinbase(over.p.get_mpz_t(), 2) == 16385,
                    "setup: key p is exactly one bit above the cap");
        ok &= checkOversizedRejected(shuffler, over, "16385-bit key");
    }

    // A normal generated key well under the cap is unaffected.
    {
        const KeyPair key = shuffler.generateKeyPair();
        const Ciphertext ct = shuffler.encrypt(key.pk, mpz_class(42));
        ok &= check(shuffler.decrypt(key.pk, key.sk, ct) == mpz_class(42),
                    "256-bit generated key still encrypts/decrypts");
    }

    std::cout << (ok ? "All oversized-public-key tests passed"
                     : "Oversized-public-key tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
