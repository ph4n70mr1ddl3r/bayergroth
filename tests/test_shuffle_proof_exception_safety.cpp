#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

// Field-by-field comparison: ShuffleProof has no equality operator.
bool sameProof(const ShuffleProof &a, const ShuffleProof &b)
{
    return a.A == b.A && a.B == b.B && a.D == b.D && a.z1 == b.z1 && a.z2 == b.z2 && a.z3 == b.z3 &&
           a.z4 == b.z4 && a.z5 == b.z5 && a.z6 == b.z6 && a.z7 == b.z7 && a.z8 == b.z8 &&
           a.z9 == b.z9 && a.z10 == b.z10 && a.t == b.t && a.u == b.u && a.d == b.d;
}

} // namespace

int main()
{
    bool ok = true;

    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(shuffler.encrypt(pk, mpz_class(m)));
    }
    const std::vector<mpz_class> randomness = {mpz_class(7), mpz_class(11), mpz_class(13)};
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof proof;
    const std::vector<Ciphertext> output =
        shuffler.shuffle(pk, input, randomness, permutation, proof);
    ok &= check(shuffler.verify(pk, input, output, permutation, proof),
                "setup: honest shuffle verifies");

    const ShuffleProof snapshot = proof;

    // A rejected shuffle must leave the caller's proof untouched (the proof is
    // built locally and committed only on success).
    ok &= check(throwsAs<std::invalid_argument>(
                    [&] { (void) shuffler.shuffle(pk, input, randomness, {0, 0, 1}, proof); }),
                "non-bijective permutation is rejected");
    ok &= check(sameProof(proof, snapshot),
                "rejected shuffle (non-bijective permutation) leaves proof unchanged");

    ok &= check(throwsAs<std::invalid_argument>([&] {
                    (void) shuffler.shuffle(pk, input, {mpz_class(7)}, permutation, proof);
                }),
                "randomness size mismatch is rejected");
    ok &= check(sameProof(proof, snapshot),
                "rejected shuffle (randomness mismatch) leaves proof unchanged");

    {
        std::vector<Ciphertext> badInput = input;
        badInput[0].a = mpz_class(0);
        ok &= check(throwsAs<std::invalid_argument>([&] {
                        (void) shuffler.shuffle(pk, badInput, randomness, permutation, proof);
                    }),
                    "malformed input ciphertext is rejected");
        ok &= check(sameProof(proof, snapshot),
                    "rejected shuffle (malformed input) leaves proof unchanged");
    }

    // A successful shuffle into a previously used proof replaces every field
    // and the resulting proof verifies.
    std::vector<Ciphertext> secondInput = input;
    secondInput[0] = shuffler.encrypt(pk, mpz_class(9));
    const std::vector<Ciphertext> secondOutput =
        shuffler.shuffle(pk, secondInput, randomness, permutation, proof);
    ok &= check(shuffler.verify(pk, secondInput, secondOutput, permutation, proof),
                "reused proof verifies after a successful shuffle");
    ok &=
        check(!sameProof(proof, snapshot), "successful reuse replaces the previous proof contents");

    std::cout << (ok ? "All shuffle proof exception-safety tests passed"
                     : "Shuffle proof exception-safety tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
