#include "bayer_groth_shuffle.h"
#include <iostream>
#include <stdexcept>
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

} // namespace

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

    // Empty input is rejected (verify() mirrors this).
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, {}, {}, {}, proof);
                }),
                "empty input rejected");

    // Randomness / permutation size mismatches are rejected.
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1)}, permutation, proof);
                }),
                "randomness size mismatch rejected");
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 1}, proof);
                }),
                "permutation size mismatch rejected");

    // Out-of-range and non-bijective permutations are rejected.
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 1, 3}, proof);
                }),
                "permutation value >= n rejected");
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, randomness, {0, 0, 1}, proof);
                }),
                "non-bijective permutation rejected");

    // Malformed input ciphertexts and out-of-range randomness are rejected
    // (the fast path validates these once, up front).
    {
        std::vector<Ciphertext> bad = input;
        bad[1].a = 0;
        ok &= check(throwsInvalidArgument([&] {
                        ShuffleProof proof;
                        (void) shuffler.shuffle(pk, bad, randomness, permutation, proof);
                    }),
                    "input ciphertext component 0 rejected");
    }
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1), pk.q, mpz_class(3)},
                                            permutation, proof);
                }),
                "randomness >= q rejected");
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, input, {mpz_class(1), mpz_class(-1), mpz_class(3)},
                                            permutation, proof);
                }),
                "negative randomness rejected");

    std::cout << (ok ? "All shuffle-validation tests passed" : "Shuffle-validation tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
