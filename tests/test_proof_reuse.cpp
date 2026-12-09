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

// Runs a full shuffle of `n` elements into `proof` and reports whether the
// resulting proof verifies.
void runShuffle(BayerGrothShuffle& bg12, const PublicKey& pk,
                std::mt19937_64& rng, size_t n,
                ShuffleProof& proof, bool& verified) {
    std::vector<Ciphertext> input;
    for (size_t i = 0; i < n; ++i) {
        input.push_back(bg12.encrypt(pk, mpz_class(static_cast<long>(i + 1))));
    }
    std::vector<size_t> permutation = BayerGrothShuffle::generatePermutation(n, rng);
    std::vector<mpz_class> randomness(n);
    for (auto& r : randomness) {
        r = bg12.generateRandomNumber(pk.q);
    }
    std::vector<Ciphertext> output =
        bg12.shuffle(pk, input, randomness, permutation, proof);
    verified = bg12.verify(pk, input, output, proof);
}

} // namespace

int main() {
    std::mt19937_64 rng(20261216);
    BayerGrothShuffle bg12(256);
    bg12.setRandomGenerator(rng);

    const KeyPair key = bg12.generateKeyPair();
    const PublicKey& pk = key.pk;

    bool ok = true;

    // Reusing a ShuffleProof for a SMALLER shuffle must not keep stale rows:
    // resize(n) only touches the outer vector, so the old rows stayed
    // oversized and verify() rejected an otherwise valid proof.
    {
        ShuffleProof proof;
        bool first = false;
        bool reused = false;
        runShuffle(bg12, pk, rng, 3, proof, first);
        ok &= check(first, "fresh 3-element shuffle verifies");
        runShuffle(bg12, pk, rng, 1, proof, reused);
        ok &= check(reused, "proof reused for a 1-element shuffle verifies");
    }

    // Reusing a ShuffleProof for a LARGER shuffle must not write out of
    // bounds: the pre-existing rows were shorter than n, so A[i][j] (and the
    // S_matrix entry next to it) ran past the end of the row.
    {
        ShuffleProof proof;
        bool first = false;
        bool reused = false;
        runShuffle(bg12, pk, rng, 1, proof, first);
        ok &= check(first, "fresh 1-element shuffle verifies");
        runShuffle(bg12, pk, rng, 3, proof, reused);
        ok &= check(reused, "proof reused for a 3-element shuffle verifies");
    }

    std::cout << (ok ? "All proof-reuse tests passed" : "Proof-reuse tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
