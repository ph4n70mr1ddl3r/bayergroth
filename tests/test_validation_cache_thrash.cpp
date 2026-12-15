#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <vector>
#include <stdexcept>

using namespace BayerGroth;

namespace {

bool runShuffle(BayerGrothShuffle &shuffler, const PublicKey &pk, int message)
{
    const Ciphertext ct = shuffler.encrypt(pk, mpz_class(message));
    const std::vector<Ciphertext> input = {ct};
    const std::vector<mpz_class> randomness = {mpz_class(7)};
    const std::vector<size_t> permutation = {0};
    ShuffleProof proof;
    const auto output = shuffler.shuffle(pk, input, randomness, permutation, proof);
    return shuffler.verify(pk, input, output, permutation, proof);
}

} // namespace

int main()
{
    bool ok = true;

    // BayerGrothShuffle memoizes the last validated public key (the cache
    // holds at most one key). Alternating between two keys through one
    // instance must keep working: each miss revalidates and replaces.
    BayerGrothShuffle shuffler(256);
    const KeyPair key1 = shuffler.generateKeyPair();
    const KeyPair key2 = shuffler.generateKeyPair();

    for (int round = 0; round < 4; ++round) {
        ok &= check(runShuffle(shuffler, key1.pk, 11),
                    "alternating keys: key1 shuffle verifies (round)");
        ok &= check(runShuffle(shuffler, key2.pk, 12),
                    "alternating keys: key2 shuffle verifies (round)");
    }

    // An invalid key in between must not poison the cache for the valid one.
    {
        PublicKey bad = key1.pk;
        bad.g = mpz_class(1);
        bool rejected = false;
        try {
            (void) shuffler.encrypt(bad, mpz_class(5));
        } catch (const std::invalid_argument &) {
            rejected = true;
        }
        ok &= check(rejected, "invalid key rejected between valid ones");
        ok &= check(runShuffle(shuffler, key1.pk, 13),
                    "valid key still verifies after an invalid key was presented");
    }

    std::cout << (ok ? "All validation-cache thrash tests passed"
                     : "Validation-cache thrash tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
