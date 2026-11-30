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
    std::mt19937_64 rng(20261130);
    BayerGrothShuffle bg12(256);
    bg12.setRandomGenerator(rng);

    const KeyPair key = bg12.generateKeyPair();

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(bg12.encrypt(key.pk, mpz_class(m)));
    }

    std::vector<mpz_class> randomness(input.size());
    for (auto& r : randomness) {
        r = bg12.generateRandomNumber(key.pk.q);
    }
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof proof;
    const std::vector<Ciphertext> output =
        bg12.shuffle(key.pk, input, randomness, permutation, proof);

    bool ok = true;
    ok &= check(bg12.verify(key.pk, input, output, proof), "valid proof is accepted");

    {
        ShuffleProof bad = proof;
        bad.permutation[0] = input.size() + 100;
        ok &= check(!bg12.verify(key.pk, input, output, bad),
                    "out-of-range permutation is rejected");
    }

    {
        ShuffleProof bad = proof;
        bad.permutation.pop_back();
        ok &= check(!bg12.verify(key.pk, input, output, bad),
                    "too-short permutation is rejected");
    }

    {
        ShuffleProof bad = proof;
        bad.permutation.push_back(0);
        ok &= check(!bg12.verify(key.pk, input, output, bad),
                    "too-long permutation is rejected");
    }

    {
        ShuffleProof bad = proof;
        bad.permutation[1] = bad.permutation[0];
        ok &= check(!bg12.verify(key.pk, input, output, bad),
                    "non-bijective permutation is rejected");
    }

    std::cout << (ok ? "All malformed-proof tests passed" : "Malformed-proof tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
