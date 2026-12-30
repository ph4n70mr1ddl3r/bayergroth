#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <random>
#include <vector>

using namespace BayerGroth;

int main()
{
    bool ok = true;

    BayerGrothShuffle shuffler(256);
    KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;

    std::vector<Ciphertext> input;
    for (int i = 1; i <= 3; ++i) {
        input.push_back(shuffler.encrypt(pk, mpz_class(i + 41)));
    }
    std::vector<mpz_class> randomness;
    for (size_t i = 0; i < input.size(); ++i) {
        randomness.push_back(shuffler.generateRandomNumber(pk.q));
    }
    std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof proof;
    auto output = shuffler.shuffle(pk, input, randomness, permutation, proof);

    // Determinism: the same transcript must always yield the same challenge
    // (guards against uninitialized/read-past-end bytes in the framing).
    const mpz_class c1 = shuffler.computeChallenge(pk, input, output, permutation, proof);
    const mpz_class c2 = shuffler.computeChallenge(pk, input, output, permutation, proof);
    ok &= check(c1 == c2, "challenge is deterministic for a fixed transcript");
    ok &= check(c1 >= mpz_class(0) && c1 < pk.q, "challenge is reduced modulo q");

    // Sensitivity: every dimension of the transcript is framed, so changing
    // any element (or the permutation claim) must change the challenge.
    {
        ShuffleProof tampered = proof;
        tampered.A[0][0] = tampered.A[0][0] + mpz_class(1);
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds commitment A");
    }
    {
        ShuffleProof tampered = proof;
        tampered.B[1][2] = tampered.B[1][2] + mpz_class(1);
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds commitment B");
    }
    {
        ShuffleProof tampered = proof;
        tampered.D[2][1] = tampered.D[2][1] + mpz_class(1);
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds commitment D");
    }
    {
        std::vector<size_t> other_perm = {0, 1, 2};
        ok &= check(shuffler.computeChallenge(pk, input, output, other_perm, proof) != c1,
                    "challenge binds the permutation claim");
    }
    {
        auto tampered_input = input;
        tampered_input[0].a = tampered_input[0].a + mpz_class(1);
        ok &= check(shuffler.computeChallenge(pk, tampered_input, output, permutation, proof) != c1,
                    "challenge binds input ciphertexts");
    }
    {
        PublicKey tampered_pk = pk;
        tampered_pk.g = tampered_pk.g + mpz_class(1);
        ok &= check(shuffler.computeChallenge(tampered_pk, input, output, permutation, proof) != c1,
                    "challenge binds public key parameters");
    }
    {
        auto tampered_output = output;
        tampered_output[0].a = tampered_output[0].a + mpz_class(1);
        ok &= check(shuffler.computeChallenge(pk, input, tampered_output, permutation, proof) != c1,
                    "challenge binds output ciphertexts");
    }
    {
        // Length framing: appending an empty row to B must change the
        // challenge (the outer size is hashed, not just row contents).
        ShuffleProof tampered = proof;
        tampered.B.push_back({});
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds the outer size of B");
    }
    {
        ShuffleProof tampered = proof;
        tampered.A.push_back({});
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds the outer size of A");
    }
    {
        ShuffleProof tampered = proof;
        tampered.D.push_back({});
        ok &= check(shuffler.computeChallenge(pk, input, output, permutation, tampered) != c1,
                    "challenge binds the outer size of D");
    }
    {
        // Row boundaries are framed: moving a value across a row boundary
        // without changing the flattened value sequence must change the hash.
        const std::vector<Ciphertext> noCiphertexts;
        const std::vector<size_t> noPermutation;
        ShuffleProof row1;
        row1.A = {{mpz_class(1), mpz_class(2)}, {mpz_class(3)}};
        ShuffleProof row2;
        row2.A = {{mpz_class(1)}, {mpz_class(2), mpz_class(3)}};
        ok &= check(
            shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, noPermutation, row1) !=
                shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, noPermutation, row2),
            "challenge frames matrix row boundaries");
    }

    std::cout << (ok ? "All transcript stability tests passed"
                     : "Transcript stability tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
