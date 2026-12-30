#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

int main()
{
    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(shuffler.encrypt(pk, mpz_class(m)));
    }
    const std::vector<mpz_class> randomness = {mpz_class(7), mpz_class(11), mpz_class(13)};
    const std::vector<size_t> permutation = {2, 0, 1};

    bool ok = true;

    // Sanity: the honest call works.
    {
        ShuffleProof proof;
        bool worked = true;
        try {
            (void) shuffler.shuffle(pk, input, randomness, permutation, proof);
        } catch (...) {
            worked = false;
        }
        ok &= check(worked, "honest shuffle succeeds");
    }

    // Zero is in-domain for shuffle randomness (the [0, q) domain, matching
    // reEncrypt); the resulting blank re-encryption still verifies.
    {
        const std::vector<mpz_class> zero_randomness(input.size(), mpz_class(0));
        ShuffleProof proof;
        const std::vector<Ciphertext> output =
            shuffler.shuffle(pk, input, zero_randomness, permutation, proof);
        ok &= check(shuffler.verify(pk, input, output, permutation, proof),
                    "shuffle with zero randomness verifies");
    }

    // Empty input is rejected (verify() mirrors this).
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, {}, {}, {}, proof);
                }),
                "empty input rejected");

    // Randomness / permutation size mismatches are rejected.
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1)}, permutation, proof);
                }),
                "randomness size mismatch rejected");
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 1}, proof);
                }),
                "permutation size mismatch rejected");

    // Out-of-range and non-bijective permutations are rejected.
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 1, 3}, proof);
                }),
                "permutation value >= n rejected");
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 0, 1}, proof);
                }),
                "non-bijective permutation rejected");

    // Malformed input ciphertexts and out-of-range randomness are rejected
    // (the fast path validates these once, up front).
    {
        std::vector<Ciphertext> bad = input;
        bad[1].a = 0;
        ok &= check(throwsAs<std::invalid_argument>([&] {
                        ShuffleProof proof;
                        (void) shuffler.shuffle(pk, bad, randomness, permutation, proof);
                    }),
                    "input ciphertext component 0 rejected");
    }
    {
        std::vector<Ciphertext> bad = input;
        bad[1].b = 0;
        ok &= check(throwsAs<std::invalid_argument>([&] {
                        ShuffleProof proof;
                        (void) shuffler.shuffle(pk, bad, randomness, permutation, proof);
                    }),
                    "input ciphertext b == 0 rejected");
    }
    {
        std::vector<Ciphertext> bad = input;
        bad[1].b = pk.p;
        ok &= check(throwsAs<std::invalid_argument>([&] {
                        ShuffleProof proof;
                        (void) shuffler.shuffle(pk, bad, randomness, permutation, proof);
                    }),
                    "input ciphertext b == p rejected");
    }
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1), pk.q, mpz_class(3)},
                                            permutation, proof);
                }),
                "randomness >= q rejected");
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1), mpz_class(-1), mpz_class(3)},
                                            permutation, proof);
                }),
                "negative randomness rejected");

    std::cout << (ok ? "All shuffle-validation tests passed" : "Shuffle-validation tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
