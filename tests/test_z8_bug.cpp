#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <vector>

using namespace BayerGroth;

int main()
{
    BayerGrothShuffle bg12(256);

    const KeyPair key = bg12.generateKeyPair();
    const PublicKey &pk = key.pk;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(bg12.encrypt(pk, mpz_class(m)));
    }

    std::vector<mpz_class> randomness(input.size());
    for (auto &r : randomness) {
        r = bg12.generateRandomNumber(pk.q);
    }
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof proof;
    const std::vector<Ciphertext> output = bg12.shuffle(pk, input, randomness, permutation, proof);

    bool ok = true;

    // z8 must bind the B row product, so it must differ from z6 which binds
    // the B column product (otherwise B rows are unbound).
    ok &= check(proof.z8[0] != proof.z6[0], "z8[0] != z6[0] - B row binding is enforced");

    // Honest proof still verifies.
    ok &= check(bg12.verify(pk, input, output, permutation, proof),
                "honest proof verification passes");

    // Tampering with a B row entry (and leaving z8 stale) must be rejected.
    {
        // Rebuild a proof where a B row product no longer matches z8.
        ShuffleProof bad = proof;
        // Corrupt z8 so it no longer matches the B row product.
        bad.z8[0] = (bad.z8[0] + mpz_class(1)) % pk.q;
        ok &= check(!bg12.verify(pk, input, output, permutation, bad),
                    "corrupted z8 (B row binding) is rejected");
    }

    // Keep the z5 == z8 A/B consistency intact and shift both row responses
    // together: the rejection must come from the row-product equations, not
    // only from the earlier z5 == z8 equality guard.
    {
        ShuffleProof bad = proof;
        bad.z8[0] = (bad.z8[0] + mpz_class(1)) % pk.q;
        bad.z5[0] = bad.z8[0];
        ok &= check(bad.z5[0] == bad.z8[0] && bad.z8[0] != proof.z8[0],
                    "setup: shifted z5/z8 remain equal and differ from the honest value");
        ok &= check(!bg12.verify(pk, input, output, permutation, bad),
                    "equally shifted z5/z8 (row responses) is rejected");
    }

    std::cout << (ok ? "All z8-bug tests passed" : "z8-bug tests FAILED") << std::endl;
    return ok ? 0 : 1;
}
