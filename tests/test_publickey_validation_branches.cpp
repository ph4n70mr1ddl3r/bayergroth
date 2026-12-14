#include "bayer_groth_shuffle.h"
#include <gmp.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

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

// isValidPublicKey() is a conjunction of many independent checks; the
// size-floor/cap tests (test_weak_public_key, test_oversized_public_key)
// only prove the size branches fire. Deleting any single structural check
// below (g == 1, h == 1, g == h, non-subgroup g/h, (p-1)/q != 2, composite
// q) must still be caught here, so each case mutates exactly one field of
// an otherwise-valid generated key and asserts rejection through both a
// throwing entry point (encrypt) and a non-throwing one (verify).
bool rejectsEverywhere(BayerGrothShuffle &shuffler, const PublicKey &pk, const Ciphertext &ct,
                       const char *label)
{
    const std::string prefix = label;
    bool ok = true;
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.encrypt(pk, mpz_class(5)); }),
                (prefix + ": encrypt rejects").c_str());
    ShuffleProof proof;
    ok &=
        check(!shuffler.verify(pk, {ct}, {ct}, {0}, proof), (prefix + ": verify rejects").c_str());
    return ok;
}

} // namespace

int main()
{
    bool ok = true;

    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &good = key.pk;
    const Ciphertext ct = shuffler.encrypt(good, mpz_class(5));

    // Sanity: the unmutated key works through both entry points.
    ok &= check(shuffler.decrypt(good, key.sk, ct) == mpz_class(5),
                "setup: generated key encrypts/decrypts");

    {
        PublicKey pk = good;
        pk.g = mpz_class(1);
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "g == 1"), "g == 1 rejected");
    }
    {
        PublicKey pk = good;
        pk.g = good.p - 1; // in range, but a non-residue: order 2, not order q
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "g = p-1 (outside subgroup)"),
                    "g outside the order-q subgroup rejected");
    }
    {
        PublicKey pk = good;
        pk.g = good.p; // at the modulus: outside [1, p)
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "g == p"), "g >= p rejected");
    }
    {
        PublicKey pk = good;
        pk.h = mpz_class(1);
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "h == 1"), "h == 1 rejected");
    }
    {
        PublicKey pk = good;
        pk.h = good.p - 1;
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "h = p-1 (outside subgroup)"),
                    "h outside the order-q subgroup rejected");
    }
    {
        PublicKey pk = good;
        pk.h = good.g; // h == g would mean sk == 1, whose discrete log is public
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "h == g"), "h == g rejected");
    }
    {
        // q' prime but (p - 1) / q' truncates to something other than 2:
        // keeps the subgroup exponentiations and primality tests meaningful
        // while tripping exactly the (p-1)/q == 2 division check first.
        PublicKey pk = good;
        mpz_class candidate = good.q + 2;
        bool found = false;
        for (int i = 0; i < 10000 && !found; ++i) {
            const mpz_class p_minus_one_div = (good.p - 1) / candidate;
            if (mpz_probab_prime_p(candidate.get_mpz_t(), 25) != 0 && p_minus_one_div != 2) {
                found = true;
            } else {
                candidate += 2;
            }
        }
        ok &= check(found, "setup: found a prime q' with (p-1)/q' != 2");
        pk.q = candidate;
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "q' with (p-1)/q' != 2"),
                    "wrong (p-1)/q ratio rejected");
    }
    {
        // p = 2q + 1 holds exactly, p is prime, g/h are subgroup members,
        // but q is composite (q' = q * odd): only isSafePrime's primality
        // test on q can reject this key. g' = 4 is a quadratic residue
        // modulo any prime p' > 2, hence in the order-q' subgroup, and
        // h' = g'^3 matches "secret key 3" exactly as in the weak-key test.
        PublicKey pk;
        bool found = false;
        for (int k = 3; k < 200000 && !found; k += 2) {
            const mpz_class qprime = good.q * k;
            const mpz_class pprime = 2 * qprime + 1;
            if (mpz_probab_prime_p(pprime.get_mpz_t(), 25) != 0) {
                pk.q = qprime;
                pk.p = pprime;
                pk.g = mpz_class(4);
                pk.h = BayerGrothShuffle::modExp(pk.g, mpz_class(3), pk.p);
                found = true;
            }
        }
        ok &= check(found, "setup: found prime p' = 2*(q*odd)+1 for the composite-q case");
        ok &= check(mpz_probab_prime_p(pk.q.get_mpz_t(), 25) == 0,
                    "setup: q' really is composite (has factor q)");
        // 25-round MR on a composite with a large prime factor passing is
        // not expected; the setup check above confirms compositeness is
        // detected, so rejection below can only come from the primality
        // branch (every other check passes by construction).
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "composite q (p = 2q+1 prime)"),
                    "composite q rejected by the primality test alone");
    }
    {
        PublicKey pk = good;
        pk.q = mpz_class(0);
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "q == 0"), "q == 0 rejected");
    }
    {
        PublicKey pk = good;
        pk.p = mpz_class(0);
        ok &= check(rejectsEverywhere(shuffler, pk, ct, "p == 0"), "p == 0 rejected");
    }

    std::cout << (ok ? "All public-key validation branch tests passed"
                     : "Public-key validation branch tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
