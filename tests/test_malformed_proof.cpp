#include "bayer_groth_shuffle.h"
#include <iostream>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    BayerGrothShuffle bg12(256);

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
    ok &= check(bg12.verify(key.pk, input, output, permutation, proof),
                "valid proof with its permutation is accepted");

    // The permutation is a verifier-supplied claim, not part of the proof,
    // so malformed claims are caught by re-running verification against them.
    {
        std::vector<size_t> bad = permutation;
        bad[0] = input.size() + 100;
        ok &= check(!bg12.verify(key.pk, input, output, bad, proof),
                    "out-of-range permutation claim is rejected");
    }

    {
        std::vector<size_t> bad = permutation;
        bad.pop_back();
        ok &= check(!bg12.verify(key.pk, input, output, bad, proof),
                    "too-short permutation claim is rejected");
    }

    {
        std::vector<size_t> bad = permutation;
        bad.push_back(0);
        ok &= check(!bg12.verify(key.pk, input, output, bad, proof),
                    "too-long permutation claim is rejected");
    }

    {
        std::vector<size_t> bad = permutation;
        bad[1] = bad[0];
        ok &= check(!bg12.verify(key.pk, input, output, bad, proof),
                    "non-bijective permutation claim is rejected");
    }

    // A well-formed but wrong permutation must also be rejected: the proof
    // binds the shuffled output to the claimed permutation via the
    // Fiat-Shamir challenge and the response equations.
    {
        const std::vector<size_t> wrong = {0, 1, 2};
        ok &= check(!bg12.verify(key.pk, input, output, wrong, proof),
                    "wrong permutation claim for an honest proof is rejected");
    }

    // The D matrix and its product d are bound by the challenge transcript
    // and the final product check: tampering with either must be rejected.
    {
        ShuffleProof tampered = proof;
        tampered.D[0][0] = BayerGrothShuffle::modMul(tampered.D[0][0], mpz_class(2), key.pk.p);
        ok &= check(!bg12.verify(key.pk, input, output, permutation, tampered),
                    "tampered D matrix entry is rejected");
    }

    {
        ShuffleProof tampered = proof;
        tampered.d = BayerGrothShuffle::modMul(tampered.d, mpz_class(2), key.pk.p);
        ok &= check(!bg12.verify(key.pk, input, output, permutation, tampered),
                    "tampered d product is rejected");
    }

    std::cout << (ok ? "All malformed-proof tests passed" : "Malformed-proof tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
