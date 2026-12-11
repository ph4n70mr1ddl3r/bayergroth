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
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(shuffler.encrypt(pk, mpz_class(m)));
    }

    std::vector<mpz_class> randomness(input.size());
    for (auto& r : randomness) {
        r = shuffler.generateRandomNumber(pk.q);
    }
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof honestProof;
    const std::vector<Ciphertext> output =
        shuffler.shuffle(pk, input, randomness, permutation, honestProof);

    bool ok = true;
    ok &= check(shuffler.verify(pk, input, output, permutation, honestProof),
                "honest shuffle proof is accepted");

    {
        ShuffleProof bad = honestProof;
        bad.z10 = pk.q - 1;
        ok &= check(!shuffler.verify(pk, input, output, permutation, bad),
                    "z10 not bound to the B commitment product is rejected");
    }

    {
        ShuffleProof bad = honestProof;
        bad.z9 = pk.q - 1;
        ok &= check(!shuffler.verify(pk, input, output, permutation, bad),
                    "z9 not bound to the A commitment product is rejected");
    }

    {
        ShuffleProof bad = honestProof;
        bad.z9 = BayerGrothShuffle::modSub(bad.z9, mpz_class(1), pk.q);
        bad.z10 = BayerGrothShuffle::modSub(bad.z10, mpz_class(1), pk.q);
        ok &= check(!shuffler.verify(pk, input, output, permutation, bad),
                    "independently altered z9/z10 responses are rejected");
    }

    std::cout << (ok ? "All proof-binding tests passed"
                     : "Proof-binding tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
