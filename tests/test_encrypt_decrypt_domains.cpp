#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>

using namespace BayerGroth;

namespace {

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

} // namespace

int main()
{
    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;
    const Ciphertext ct = shuffler.encrypt(pk, mpz_class(5));

    bool ok = true;

    // encrypt accepts exactly [1, p): the boundaries just inside work, and
    // just outside (0, p, negative) throw instead of silently wrapping.
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, mpz_class(0)); }),
                "encrypt rejects message 0");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, mpz_class(-1)); }),
                "encrypt rejects negative message");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, pk.p); }),
                "encrypt rejects message p");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, pk.p + 1); }),
                "encrypt rejects message p + 1");
    {
        const Ciphertext lo = shuffler.encrypt(pk, mpz_class(1));
        ok &= check(shuffler.decrypt(pk, key.sk, lo) == mpz_class(1),
                    "encrypt/decrypt round-trips message 1 (lower boundary)");
    }
    {
        const Ciphertext hi = shuffler.encrypt(pk, pk.p - 1);
        ok &= check(shuffler.decrypt(pk, key.sk, hi) == pk.p - 1,
                    "encrypt/decrypt round-trips message p - 1 (upper boundary)");
    }

    // decrypt rejects secret keys outside [1, q): 0 and negative keys would
    // otherwise decrypt to b itself (the ciphertext hides nothing then).
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.decrypt(pk, mpz_class(0), ct); }),
                "decrypt rejects secret key 0");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.decrypt(pk, mpz_class(-3), ct); }),
                "decrypt rejects negative secret key");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.decrypt(pk, pk.q, ct); }),
                "decrypt rejects secret key q");
    // The largest valid secret key still decrypts correctly.
    ok &= check(shuffler.decrypt(pk, key.sk, ct) == mpz_class(5), "honest decrypt still succeeds");

    // A wrong-but-in-range secret key is not rejected (decrypt cannot know
    // it is wrong); it must simply produce garbage rather than the message.
    // Pinning this guards against a future "helpful" change that returns
    // the message regardless of sk -- and documents that wrong-key output
    // is not an oracle for the plaintext.
    {
        const mpz_class wrong_sk = (key.sk + 1) % pk.q;
        ok &= check(wrong_sk != key.sk && wrong_sk >= 1,
                    "setup: wrong key is in [1, q) and differs from the real sk");
        ok &= check(shuffler.decrypt(pk, wrong_sk, ct) != mpz_class(5),
                    "decrypt with a wrong in-range key does not recover the message");
    }

    // sk == 1 is inside decrypt's numeric domain [1, q) and is not rejected
    // as an operand, but the matching public key would have h == g, which
    // isValidPublicKey rejects (sk == 1 is publicly derivable). With an
    // honest pk, sk == 1 is therefore just a wrong key: it must produce
    // garbage, not the plaintext. (Equality with 5 would require
    // (h/g)^r == 1 for the encryption randomness r != 0, i.e. sk == 1 mod q.)
    ok &= check(shuffler.decrypt(pk, mpz_class(1), ct) != mpz_class(5),
                "decrypt with sk == 1 does not recover the message under an honest key");

    std::cout << (ok ? "All encrypt/decrypt domain tests passed"
                     : "Encrypt/decrypt domain tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
