#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>

using namespace BayerGroth;

int main()
{
    BayerGrothShuffle sh(256);
    const KeyPair key = sh.generateKeyPair();
    const PublicKey &pk = key.pk;
    const Ciphertext ct = sh.encrypt(pk, mpz_class(5));

    bool ok = true;

    // reEncrypt rejects invalid public key instead of crashing/UB.
    {
        PublicKey bad = pk;
        bad.p = 0;
        bool threw = false;
        try {
            (void) sh.reEncrypt(bad, ct, mpz_class(3));
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects invalid public key (p==0)");
    }

    // reEncrypt rejects malformed ciphertext components on either side.
    {
        Ciphertext badCt = ct;
        badCt.a = 0;
        bool threw = false;
        try {
            (void) sh.reEncrypt(pk, badCt, mpz_class(3));
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects ciphertext component outside [1,p)");

        badCt = ct;
        badCt.b = 0;
        threw = false;
        try {
            (void) sh.reEncrypt(pk, badCt, mpz_class(3));
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects ciphertext b == 0");

        badCt = ct;
        badCt.b = pk.p;
        threw = false;
        try {
            (void) sh.reEncrypt(pk, badCt, mpz_class(3));
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects ciphertext b == p");
    }

    // reEncrypt rejects out-of-range randomness (both ends of [0,q)).
    {
        bool threw = false;
        try {
            (void) sh.reEncrypt(pk, ct, pk.q); // r must be < q
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects randomness outside [0,q)");

        threw = false;
        try {
            (void) sh.reEncrypt(pk, ct, mpz_class(-1)); // r must be >= 0
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "reEncrypt rejects negative randomness");
    }

    // decrypt rejects invalid public key instead of crashing/UB.
    {
        PublicKey bad = pk;
        bad.p = 0;
        bool threw = false;
        try {
            (void) sh.decrypt(bad, key.sk, ct);
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "decrypt rejects invalid public key (p==0)");
    }

    // decrypt rejects malformed ciphertext component.
    {
        Ciphertext badCt = ct;
        badCt.b = pk.p; // not in [1,p)
        bool threw = false;
        try {
            (void) sh.decrypt(pk, key.sk, badCt);
        } catch (const std::invalid_argument &) {
            threw = true;
        } catch (...) {
        }
        ok &= check(threw, "decrypt rejects ciphertext component outside [1,p)");
    }

    std::cout << (ok ? "All reEncrypt/decrypt validation tests passed"
                     : "reEncrypt/decrypt validation tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
