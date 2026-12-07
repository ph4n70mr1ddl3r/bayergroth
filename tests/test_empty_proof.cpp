#include "bayer_groth_shuffle.h"
#include <iostream>
#include <random>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    std::mt19937_64 rng(20261207);
    BayerGrothShuffle shuffler(256);
    shuffler.setRandomGenerator(rng);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;

    std::vector<Ciphertext> emptyInput;
    std::vector<Ciphertext> emptyOutput;

    bool ok = true;

    // An empty shuffle is not a valid proof statement for this API
    // (shuffle() rejects empty input). verify() must reject it rather than
    // accepting an arbitrary/default-constructed proof.
    {
        ShuffleProof bogus;
        ok &= check(!shuffler.verify(pk, emptyInput, emptyOutput, bogus),
                    "empty input/output with default proof is rejected");
    }

    {
        ShuffleProof bogus;
        bogus.z9 = 123;
        bogus.z10 = 456;
        bogus.t = 789;
        bogus.u = 101112;
        bogus.d = 131415;
        bogus.permutation = {0, 1, 2}; // nonsense
        ok &= check(!shuffler.verify(pk, emptyInput, emptyOutput, bogus),
                    "empty input/output with garbage proof is rejected");
    }

    // Sanity: a real non-empty shuffle still verifies.
    {
        std::vector<Ciphertext> input;
        input.push_back(shuffler.encrypt(pk, mpz_class(7)));
        std::vector<mpz_class> randomness = {shuffler.generateRandomNumber(pk.q)};
        std::vector<size_t> perm = {0};
        ShuffleProof proof;
        std::vector<Ciphertext> output = shuffler.shuffle(pk, input, randomness, perm, proof);
        ok &= check(shuffler.verify(pk, input, output, proof),
                    "non-empty honest shuffle still verifies");
    }

    std::cout << (ok ? "All empty-proof tests passed" : "Empty-proof tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
