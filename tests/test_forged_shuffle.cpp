#include "bayer_groth_shuffle.h"
#include <iostream>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

ShuffleProof forgeProof(BayerGrothShuffle &shuffler, const PublicKey &pk,
                        const std::vector<Ciphertext> &input, const std::vector<Ciphertext> &output)
{
    const size_t n = input.size();
    const mpz_class &p = pk.p;
    const mpz_class &q = pk.q;

    for (int attempt = 0; attempt < 100; ++attempt) {
        ShuffleProof proof;
        const std::vector<size_t> identityPerm = [&] {
            std::vector<size_t> id(n);
            for (size_t i = 0; i < n; ++i)
                id[i] = i;
            return id;
        }();
        proof.A.assign(n, std::vector<mpz_class>(n));
        proof.B.assign(n, std::vector<mpz_class>(n));
        proof.D.assign(n, std::vector<mpz_class>(n));

        std::vector<std::vector<mpz_class>> s(n, std::vector<mpz_class>(n));
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = 0; j < n; ++j) {
                s[i][j] = shuffler.generateRandomNumber(q);
                proof.A[i][j] = BayerGrothShuffle::modExp(pk.g, s[i][j], p);
                proof.B[i][j] = BayerGrothShuffle::modExp(pk.h, s[i][j], p);
                proof.D[i][j] = BayerGrothShuffle::modMul(proof.A[i][j], proof.B[i][j], p);
            }
        }

        const mpz_class challenge =
            shuffler.computeChallenge(pk, input, output, identityPerm, proof);
        if (challenge == 0 || challenge == 1) {
            continue;
        }

        std::vector<mpz_class> rowSum(n, mpz_class(0));
        std::vector<mpz_class> colSum(n, mpz_class(0));
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = 0; j < n; ++j) {
                rowSum[i] = BayerGrothShuffle::modAdd(rowSum[i], s[i][j], q);
                colSum[j] = BayerGrothShuffle::modAdd(colSum[j], s[i][j], q);
            }
        }

        proof.z1.assign(n, mpz_class(1));
        proof.z2.assign(n, mpz_class(1));
        proof.z3.resize(n);
        proof.z4.resize(n);
        proof.z5.resize(n);
        proof.z6.resize(n);
        proof.z7.resize(n);
        proof.z8.resize(n);
        bool usable = true;
        for (size_t i = 0; i < n; ++i) {
            proof.z3[i] = s[i][i];
            proof.z4[i] = s[i][i];
            // Honest shape (see computeResponses): z5/z8 are the row
            // response, z6/z7 the column response, duplicated across the
            // A (g) and B (h) bases. Build the forgery in that shape so the
            // verifier's per-element/product checks -- not the A/B
            // consistency equality -- are what reject it.
            proof.z5[i] = BayerGrothShuffle::modMul(rowSum[i], challenge, q);
            proof.z8[i] = proof.z5[i];
            proof.z6[i] = BayerGrothShuffle::modMul(colSum[i], challenge, q);
            proof.z7[i] = proof.z6[i];
            if (proof.z3[i] == 0 || proof.z5[i] == 0 || proof.z6[i] == 0) {
                usable = false;
            }
        }
        if (!usable) {
            continue;
        }

        proof.z9 = 1;
        proof.z10 = 1;
        proof.t = BayerGrothShuffle::modExp(pk.g, mpz_class(static_cast<int>(n)), p);
        proof.u = BayerGrothShuffle::modExp(pk.h, mpz_class(static_cast<int>(n)), p);
        proof.d = 1;
        for (size_t i = 0; i < n; ++i) {
            proof.d = BayerGrothShuffle::modMul(proof.d, proof.D[i][i], p);
        }
        return proof;
    }

    throw std::runtime_error("Failed to construct forged proof");
}

} // namespace

int main()
{
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();

    std::vector<Ciphertext> input;
    for (int m = 1; m <= 3; ++m) {
        input.push_back(shuffler.encrypt(key.pk, mpz_class(m)));
    }

    const std::vector<size_t> permutation = {2, 0, 1};
    std::vector<mpz_class> randomness(input.size());
    for (auto &r : randomness) {
        r = shuffler.generateRandomNumber(key.pk.q);
    }

    ShuffleProof honestProof;
    const std::vector<Ciphertext> honestOutput =
        shuffler.shuffle(key.pk, input, randomness, permutation, honestProof);

    bool ok = true;
    ok &= check(shuffler.verify(key.pk, input, honestOutput, permutation, honestProof),
                "honest shuffle proof is accepted");

    std::vector<Ciphertext> forgedOutput;
    for (int m = 7; m <= 9; ++m) {
        forgedOutput.push_back(shuffler.encrypt(key.pk, mpz_class(m)));
    }

    const ShuffleProof forged = forgeProof(shuffler, key.pk, input, forgedOutput);
    ok &= check(!shuffler.verify(key.pk, input, forgedOutput, std::vector<size_t>{0, 1, 2}, forged),
                "forged proof for an output that is not a shuffle is rejected");

    std::cout << (ok ? "All forged-proof tests passed" : "Forged-proof tests FAILED") << std::endl;
    return ok ? 0 : 1;
}
