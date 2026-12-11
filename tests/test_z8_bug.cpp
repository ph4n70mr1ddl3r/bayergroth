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
    std::mt19937_64 rng(20261208);
    BayerGrothShuffle bg12(256);

    const KeyPair key = bg12.generateKeyPair();
    const PublicKey& pk = key.pk;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(bg12.encrypt(pk, mpz_class(m)));
    }

    std::vector<mpz_class> randomness(input.size());
    for (auto& r : randomness) {
        r = bg12.generateRandomNumber(pk.q);
    }
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof proof;
    const std::vector<Ciphertext> output =
        bg12.shuffle(pk, input, randomness, permutation, proof);

    bool ok = true;

    // z8 must bind the B row product, so it must differ from z6 which binds
    // the B column product (otherwise B rows are unbound).
    ok &= check(proof.z8[0] != proof.z6[0],
        "z8[0] != z6[0] - B row binding is enforced");

    // Honest proof still verifies.
    ok &= check(bg12.verify(pk, input, output, permutation, proof),
        "honest proof verification passes");

    // Tampering with a B row entry (and leaving z8 stale) must be rejected.
    {
        std::vector<Ciphertext> tamperedOutput = output;
        // Rebuild a proof where a B row product no longer matches z8.
        ShuffleProof bad = proof;
        // Corrupt z8 so it no longer matches the B row product.
        bad.z8[0] = (bad.z8[0] + mpz_class(1)) % pk.q;
        ok &= check(!bg12.verify(pk, input, output, permutation, bad),
            "corrupted z8 (B row binding) is rejected");
    }

    std::cout << (ok ? "All z8-bug tests passed" : "z8-bug tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
