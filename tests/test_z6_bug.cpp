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

    // Check that z5 and z6 are DIFFERENT (they should be, since z5 checks row product and z6 checks
    // column product)
    ok &= check(proof.z5[0] != proof.z6[0], "z5[0] != z6[0] - column binding is enforced");

    // For honest proofs, verification should still pass
    ok &= check(bg12.verify(pk, input, output, permutation, proof),
                "honest proof verification passes despite z5 != z6");

    // Tampering with z6 (the B column binding) must be rejected: setting it
    // to z5's row value reproduces the old bug and must not verify.
    {
        ShuffleProof bad = proof;
        bad.z6[0] = bad.z5[0];
        std::cout << "\nZ5 and Z6 values (buggy code would have them equal):" << std::endl;
        std::cout << "  z5[0] = " << proof.z5[0].get_str() << std::endl;
        std::cout << "  z6[0] = " << proof.z6[0].get_str() << std::endl;
        ok &= check(!bg12.verify(pk, input, output, permutation, bad),
                    "z6 forced to the row value (z5) is rejected");
    }

    // Keep the z6 == z7 A/B consistency intact and shift both column
    // responses together: the rejection must come from the column-product
    // equations, not only from the earlier z6 == z7 equality guard.
    {
        ShuffleProof bad = proof;
        bad.z6[0] = (bad.z6[0] + mpz_class(1)) % pk.q;
        bad.z7[0] = bad.z6[0];
        ok &= check(bad.z6[0] == bad.z7[0] && bad.z6[0] != proof.z6[0],
                    "setup: shifted z6/z7 remain equal and differ from the honest value");
        ok &= check(!bg12.verify(pk, input, output, permutation, bad),
                    "equally shifted z6/z7 (column responses) is rejected");
    }

    std::cout << (ok ? "All z6-bug tests passed" : "z6-bug tests FAILED") << std::endl;
    return ok ? 0 : 1;
}
