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

mpz_class randExp(BayerGrothShuffle& shuffler, const mpz_class& q) {
    mpz_class v = shuffler.generateRandomNumber(q);
    while (v == 0) {
        v = shuffler.generateRandomNumber(q);
    }
    return v;
}

// Build a complete proof for (input, output) under permutation `perm` with
// known witnesses (inputRand/outputRand). A is bound to exponent matrix SA
// (A_ij = g^SA_ij) and B to SB (B_ij = h^SB_ij); the honest prover uses
// SA == SB, a cheating prover may decouple them.
ShuffleProof buildProof(BayerGrothShuffle& shuffler,
                        const PublicKey& pk,
                        const std::vector<Ciphertext>& input,
                        const std::vector<Ciphertext>& output,
                        const std::vector<size_t>& perm,
                        const std::vector<mpz_class>& inputRand,
                        const std::vector<mpz_class>& outputRand,
                        const std::vector<std::vector<mpz_class>>& SA,
                        const std::vector<std::vector<mpz_class>>& SB) {
    const size_t n = input.size();
    const mpz_class& p = pk.p;
    const mpz_class& q = pk.q;

    ShuffleProof proof;
    proof.permutation = perm;
    proof.A.assign(n, std::vector<mpz_class>(n));
    proof.B.assign(n, std::vector<mpz_class>(n));
    proof.D.assign(n, std::vector<mpz_class>(n));
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            proof.A[i][j] = BayerGrothShuffle::modExp(pk.g, SA[i][j], p);
            proof.B[i][j] = BayerGrothShuffle::modExp(pk.h, SB[i][j], p);
            proof.D[i][j] = BayerGrothShuffle::modExp(
                pk.g, randExp(shuffler, q), p);
        }
    }

    const mpz_class challenge = shuffler.computeChallenge(pk, input, output, proof);

    std::vector<mpz_class> rowSumA(n, mpz_class(0)), colSumA(n, mpz_class(0));
    std::vector<mpz_class> rowSumB(n, mpz_class(0)), colSumB(n, mpz_class(0));
    mpz_class totalA(0), totalB(0);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            rowSumA[i] = BayerGrothShuffle::modAdd(rowSumA[i], SA[i][j], q);
            colSumA[j] = BayerGrothShuffle::modAdd(colSumA[j], SA[i][j], q);
            rowSumB[i] = BayerGrothShuffle::modAdd(rowSumB[i], SB[i][j], q);
            colSumB[j] = BayerGrothShuffle::modAdd(colSumB[j], SB[i][j], q);
        }
        totalA = BayerGrothShuffle::modAdd(totalA, rowSumA[i], q);
        totalB = BayerGrothShuffle::modAdd(totalB, rowSumB[i], q);
    }

    std::vector<size_t> invPerm(n);
    for (size_t j = 0; j < n; ++j) {
        invPerm[perm[j]] = j;
    }

    proof.z1.resize(n);
    proof.z2.resize(n);
    proof.z3.resize(n);
    proof.z4.resize(n);
    proof.z5.resize(n);
    proof.z6.resize(n);
    proof.z7.resize(n);
    proof.z8.resize(n);
    for (size_t i = 0; i < n; ++i) {
        proof.z1[i] = BayerGrothShuffle::modAdd(
            outputRand[i],
            BayerGrothShuffle::modMul(challenge, inputRand[perm[i]], q), q);
        proof.z2[i] = BayerGrothShuffle::modAdd(
            inputRand[i],
            BayerGrothShuffle::modMul(challenge, rowSumA[i], q), q);
        proof.z3[i] = SA[i][perm[i]];
        proof.z4[i] = SA[invPerm[i]][i];
        proof.z5[i] = BayerGrothShuffle::modMul(challenge, rowSumA[i], q);
        proof.z6[i] = BayerGrothShuffle::modMul(challenge, colSumB[i], q);
        proof.z7[i] = BayerGrothShuffle::modMul(challenge, colSumA[i], q);
        proof.z8[i] = BayerGrothShuffle::modMul(challenge, rowSumB[i], q);
    }
    proof.z9 = BayerGrothShuffle::modMul(challenge, totalA, q);
    proof.z10 = BayerGrothShuffle::modMul(challenge, totalB, q);

    mpz_class sumZ1(0);
    for (size_t i = 0; i < n; ++i) {
        sumZ1 = BayerGrothShuffle::modAdd(sumZ1, proof.z1[i], q);
    }
    proof.t = BayerGrothShuffle::modExp(pk.g, sumZ1, p);
    proof.u = BayerGrothShuffle::modExp(pk.h, sumZ1, p);

    proof.d = mpz_class(1);
    for (size_t i = 0; i < n; ++i) {
        proof.d = BayerGrothShuffle::modMul(proof.d, proof.D[i][perm[i]], p);
    }
    return proof;
}

} // namespace

int main() {
    std::mt19937_64 rng(20261208);
    BayerGrothShuffle shuffler(256);
    shuffler.setRandomGenerator(rng);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;
    const size_t n = 3;

    std::vector<Ciphertext> input;
    for (int m = 1; m <= static_cast<int>(n); ++m) {
        input.push_back(shuffler.encrypt(pk, mpz_class(m)));
    }

    std::vector<mpz_class> inputRand(n), outputRand(n);
    for (size_t i = 0; i < n; ++i) {
        inputRand[i] = randExp(shuffler, pk.q);
        outputRand[i] = randExp(shuffler, pk.q);
    }
    const std::vector<size_t> perm = {2, 0, 1};

    // Output deck built manually (as the honest shuffle() would) so the test
    // knows every witness needed to construct proofs from scratch.
    std::vector<Ciphertext> output(n);
    for (size_t i = 0; i < n; ++i) {
        output[i] = shuffler.reEncrypt(pk, input[perm[i]], inputRand[perm[i]]);
        output[i].a = BayerGrothShuffle::modMul(
            output[i].a, BayerGrothShuffle::modExp(pk.g, outputRand[i], pk.p), pk.p);
        output[i].b = BayerGrothShuffle::modMul(
            output[i].b, BayerGrothShuffle::modExp(pk.h, outputRand[i], pk.p), pk.p);
    }

    std::vector<std::vector<mpz_class>> SA(n, std::vector<mpz_class>(n));
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            SA[i][j] = randExp(shuffler, pk.q);
        }
    }

    bool ok = true;

    // Honest-style proof: A and B commit to the same exponent matrix.
    {
        const ShuffleProof honest = buildProof(
            shuffler, pk, input, output, perm, inputRand, outputRand, SA, SA);
        ok &= check(shuffler.verify(pk, input, output, honest),
                    "proof with A/B bound to the same exponent matrix is accepted");
    }

    // Cheating prover: B commits to a different exponent matrix than A at
    // off-permutation-diagonal entry (0,0). Every response is recomputed to
    // match its own matrix, so only the missing A/B consistency binding
    // (z5 == z8, z6 == z7, z9 == z10) can reject this proof.
    {
        std::vector<std::vector<mpz_class>> SB = SA;
        SB[0][0] = BayerGrothShuffle::modAdd(SB[0][0], mpz_class(12345), pk.q);

        const ShuffleProof forged = buildProof(
            shuffler, pk, input, output, perm, inputRand, outputRand, SA, SB);

        ok &= check(forged.z5[0] != forged.z8[0],
                    "setup: forged proof decouples z8 (B row) from z5 (A row)");
        ok &= check(forged.z6[0] != forged.z7[0],
                    "setup: forged proof decouples z6 (B col) from z7 (A col)");
        ok &= check(forged.z9 != forged.z10,
                    "setup: forged proof decouples z10 (B total) from z9 (A total)");
        ok &= check(!shuffler.verify(pk, input, output, forged),
                    "proof with A/B committed to different exponent matrices is rejected");
    }

    std::cout << (ok ? "All A/B response binding tests passed"
                     : "A/B response binding tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
