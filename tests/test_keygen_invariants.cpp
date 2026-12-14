#include "bayer_groth_shuffle.h"
#include <iostream>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main()
{
    bool ok = true;

    // generateKeyPair() must always emit keys satisfying the documented
    // invariants: p = 2q+1 a safe prime, g in the order-q subgroup with
    // g != 1, and a secret key in [2, q). The generator search now draws
    // g = e^2 mod p from a uniform exponent e in [2, q+1] (the first draw
    // is always accepted); these invariants are its contract.
    BayerGrothShuffle shuffler(512);
    for (int trial = 0; trial < 8; ++trial) {
        const KeyPair key = shuffler.generateKeyPair();
        const PublicKey &pk = key.pk;

        const bool sizes = mpz_sizeinbase(pk.p.get_mpz_t(), 2) == 512 &&
                           mpz_sizeinbase(pk.q.get_mpz_t(), 2) == 511;
        const bool safe_prime = pk.p == 2 * pk.q + 1 &&
                                mpz_probab_prime_p(pk.p.get_mpz_t(), 25) != 0 &&
                                mpz_probab_prime_p(pk.q.get_mpz_t(), 25) != 0;
        const bool g_order =
            pk.g > mpz_class(1) && BayerGrothShuffle::modExp(pk.g, pk.q, pk.p) == mpz_class(1);
        const bool h_matches = BayerGrothShuffle::modExp(pk.g, key.sk, pk.p) == pk.h;
        const bool sk_range = key.sk > mpz_class(1) && key.sk < pk.q;
        const bool distinct_generators = pk.g != pk.h;

        ok &= check(sizes && safe_prime && g_order && h_matches && sk_range && distinct_generators,
                    "generated key satisfies p=2q+1, g in subgroup, h=g^sk, sk in [2,q)");
        if (!(sizes && safe_prime && g_order && h_matches && sk_range && distinct_generators)) {
            std::cout << "    trial " << trial << " detail: sizes=" << sizes
                      << " safe_prime=" << safe_prime << " g_order=" << g_order
                      << " h_matches=" << h_matches << " sk_range=" << sk_range
                      << " g!=h=" << distinct_generators << std::endl;
        }
    }

    std::cout << (ok ? "All keygen invariant tests passed" : "Keygen invariant tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
