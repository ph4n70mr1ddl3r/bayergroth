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

mpz_class pickFactor(const PublicKey &pk, BayerGrothShuffle &shuffler)
{
    mpz_class k = shuffler.generateRandomNumber(pk.q);
    while (k == 1 || k == 0) {
        k = shuffler.generateRandomNumber(pk.q);
    }
    return k;
}

} // namespace

int main()
{
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;
    const size_t n = 3;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= static_cast<int>(n); ++m) {
        input.push_back(shuffler.encrypt(pk, mpz_class(m)));
    }

    std::vector<mpz_class> randomness(n);
    for (auto &r : randomness) {
        r = shuffler.generateRandomNumber(pk.q);
    }
    const std::vector<size_t> permutation = {2, 0, 1};

    ShuffleProof honestProof;
    const std::vector<Ciphertext> honestOutput =
        shuffler.shuffle(pk, input, randomness, permutation, honestProof);

    bool ok = true;
    ok &= check(shuffler.verify(pk, input, honestOutput, permutation, honestProof),
                "honest shuffle proof is accepted");

    // Rebalance the b components by k and k^-1. The products of both the a and
    // b components stay unchanged, but per-ciphertext link checks must still
    // reject this because individual ciphertexts no longer match the input.
    const mpz_class k = pickFactor(pk, shuffler);
    mpz_class kInv;
    if (mpz_invert(kInv.get_mpz_t(), k.get_mpz_t(), pk.p.get_mpz_t()) == 0) {
        std::cerr << "Failed to invert rebalancing factor" << std::endl;
        return 1;
    }

    std::vector<Ciphertext> rebalanced = input;
    rebalanced[0].b = BayerGrothShuffle::modMul(rebalanced[0].b, k, pk.p);
    rebalanced[1].b = BayerGrothShuffle::modMul(rebalanced[1].b, kInv, pk.p);
    rebalanced[2].b = input[2].b;

    ShuffleProof proof;
    const std::vector<size_t> identityPerm = {0, 1, 2};
    proof.A.assign(n, std::vector<mpz_class>(n));
    proof.B.assign(n, std::vector<mpz_class>(n));
    proof.D.assign(n, std::vector<mpz_class>(n));

    std::vector<std::vector<mpz_class>> s(n, std::vector<mpz_class>(n));
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            s[i][j] = shuffler.generateRandomNumber(pk.q);
            proof.A[i][j] = BayerGrothShuffle::modExp(pk.g, s[i][j], pk.p);
            proof.B[i][j] = BayerGrothShuffle::modExp(pk.h, s[i][j], pk.p);
            proof.D[i][j] = BayerGrothShuffle::modMul(proof.A[i][j], proof.B[i][j], pk.p);
        }
    }

    const mpz_class challenge =
        shuffler.computeChallenge(pk, input, rebalanced, identityPerm, proof);

    std::vector<mpz_class> rowSum(n, mpz_class(0));
    std::vector<mpz_class> colSum(n, mpz_class(0));
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            rowSum[i] = BayerGrothShuffle::modAdd(rowSum[i], s[i][j], pk.q);
            colSum[j] = BayerGrothShuffle::modAdd(colSum[j], s[i][j], pk.q);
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
    for (size_t i = 0; i < n; ++i) {
        proof.z3[i] = s[i][i];
        proof.z4[i] = s[i][i];
        // Honest shape (see computeResponses): z5/z8 are the row response,
        // z6/z7 the column response, duplicated across the A (g) and B (h)
        // bases. Build the forgery in that shape so the verifier's
        // per-element link checks -- not the A/B consistency equality --
        // are what reject it.
        proof.z5[i] = BayerGrothShuffle::modMul(rowSum[i], challenge, pk.q);
        proof.z8[i] = proof.z5[i];
        proof.z6[i] = BayerGrothShuffle::modMul(colSum[i], challenge, pk.q);
        proof.z7[i] = proof.z6[i];
    }

    const mpz_class sumZ2 = mpz_class(static_cast<int>(n));
    const mpz_class sumZ2MinusZ9 = sumZ2 - mpz_class(1);
    const mpz_class exponent = BayerGrothShuffle::modMul(
        BayerGrothShuffle::modSub(challenge, mpz_class(1), pk.q), sumZ2MinusZ9, pk.q);
    proof.z1[0] = BayerGrothShuffle::modSub(exponent, sumZ2MinusZ9, pk.q);
    if (proof.z1[0] == 0) {
        proof.z1[0] = pk.q - 1;
        proof.z1[1] = 2;
    }

    proof.z9 = 1;
    proof.z10 = 1;
    proof.t = BayerGrothShuffle::modExp(pk.g, exponent, pk.p);
    proof.u = BayerGrothShuffle::modExp(pk.h, exponent, pk.p);
    proof.d = 1;
    for (size_t i = 0; i < n; ++i) {
        proof.d = BayerGrothShuffle::modMul(proof.d, proof.D[i][i], pk.p);
    }

    ok &= check(!shuffler.verify(pk, input, rebalanced, identityPerm, proof),
                "product-preserving ciphertext rebalancing is rejected");

    std::cout << (ok ? "All rebalanced-ciphertext tests passed"
                     : "Rebalanced-ciphertext tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
