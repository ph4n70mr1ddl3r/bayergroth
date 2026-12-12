#include "bayer_groth_shuffle.h"
#include <gmp.h>
#include <iostream>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

// Ground truth for the documented definition ("sums of the byte lengths of
// the components' magnitudes"): the number of bytes mpz_export writes for
// the magnitude, which is 0 for zero.
size_t exportedSize(const mpz_class& v) {
    unsigned char buffer[64];
    size_t count = 0;
    mpz_export(buffer, &count, 1, 1, 0, 0, v.get_mpz_t());
    return count;
}

size_t expectedProofSize(const ShuffleProof& proof) {
    size_t size = 0;
    for (const auto& row : proof.A) {
        for (const auto& val : row) size += exportedSize(val);
    }
    for (const auto& row : proof.B) {
        for (const auto& val : row) size += exportedSize(val);
    }
    for (const auto& row : proof.D) {
        for (const auto& val : row) size += exportedSize(val);
    }
    for (const auto& val : proof.z1) size += exportedSize(val);
    for (const auto& val : proof.z2) size += exportedSize(val);
    for (const auto& val : proof.z3) size += exportedSize(val);
    for (const auto& val : proof.z4) size += exportedSize(val);
    for (const auto& val : proof.z5) size += exportedSize(val);
    for (const auto& val : proof.z6) size += exportedSize(val);
    for (const auto& val : proof.z7) size += exportedSize(val);
    for (const auto& val : proof.z8) size += exportedSize(val);
    size += exportedSize(proof.z9);
    size += exportedSize(proof.z10);
    size += exportedSize(proof.t);
    size += exportedSize(proof.u);
    size += exportedSize(proof.d);
    return size;
}

} // namespace

int main() {
    bool ok = true;

    // serializedMpzSize() used (mpz_sizeinbase(v, 2) + 7) / 8 unguarded, but
    // mpz_sizeinbase(0, 2) == 1, so every zero component was counted as one
    // byte even though its magnitude serializes to zero bytes -- the same
    // formula in hashMpzToDigest() special-cases zero to size 0. An entirely
    // empty proof therefore reported 5 bytes (z9/z10/t/u/d) instead of 0, and
    // any proof/ciphertext containing a zero component overcounted by one
    // byte per zero.
    {
        const Ciphertext zero{mpz_class(0), mpz_class(0)};
        ok &= check(estimateCiphertextSize(zero) == 0,
                    "zero ciphertext estimates to 0 bytes");
    }
    {
        const Ciphertext mixed{mpz_class(0), mpz_class(1)};
        ok &= check(estimateCiphertextSize(mixed) == 1,
                    "ciphertext (0, 1) estimates to 1 byte");
        const Ciphertext mixed2{mpz_class(1), mpz_class(0)};
        ok &= check(estimateCiphertextSize(mixed2) == 1,
                    "ciphertext (1, 0) estimates to 1 byte");
    }
    {
        const ShuffleProof empty;
        ok &= check(estimateProofSize(empty) == 0,
                    "default (empty) proof estimates to 0 bytes");
    }

    // Non-zero magnitudes are unaffected: sizes are the byte lengths of the
    // magnitudes, so negative values count like their absolute values.
    {
        const Ciphertext ct{mpz_class(255), mpz_class(256)};
        ok &= check(estimateCiphertextSize(ct) == 3,
                    "ciphertext (255, 256) estimates to 1 + 2 bytes");
        const Ciphertext neg{mpz_class(-256), mpz_class(0)};
        ok &= check(estimateCiphertextSize(neg) == 2,
                    "ciphertext (-256, 0) estimates by magnitude to 2 bytes");
    }
    {
        ShuffleProof proof;
        proof.A = {{mpz_class(0), mpz_class(255)}, {mpz_class(-256), mpz_class(65536)}};
        proof.z1 = {mpz_class(0), mpz_class(5)};
        proof.z9 = mpz_class(0);
        proof.t = mpz_class(1);
        // A, B, D rows: (0 + 1) + (2 + 3) = 6; z1: 0 + 1 = 1; z9: 0; t: 1.
        ok &= check(estimateProofSize(proof) == 8,
                    "synthetic proof with zero components estimates to 8 bytes");
        ok &= check(estimateProofSize(proof) == expectedProofSize(proof),
                    "estimate matches mpz_export byte counts for every component");
    }

    // An honest shuffle's proof contains no zero components in practice, so
    // its estimate must be unchanged by the fix (and still agree with the
    // independent exported-byte count).
    {
        BayerGrothShuffle shuffler(256);
        const KeyPair key = shuffler.generateKeyPair();
        std::vector<Ciphertext> input;
        for (int m = 1; m <= 2; ++m) {
            input.push_back(shuffler.encrypt(key.pk, mpz_class(m)));
        }
        const std::vector<mpz_class> randomness = {mpz_class(7), mpz_class(11)};
        const std::vector<size_t> permutation = {1, 0};
        ShuffleProof proof;
        const std::vector<Ciphertext> output =
            shuffler.shuffle(key.pk, input, randomness, permutation, proof);
        ok &= check(shuffler.verify(key.pk, input, output, permutation, proof),
                    "setup: honest 2-element shuffle verifies");
        ok &= check(estimateProofSize(proof) == expectedProofSize(proof),
                    "honest proof estimate matches exported byte counts");
        ok &= check(estimateCiphertextSize(output[0]) ==
                        exportedSize(output[0].a) + exportedSize(output[0].b),
                    "honest ciphertext estimate matches exported byte counts");
    }

    std::cout << (ok ? "All estimate-size zero tests passed"
                     : "Estimate-size zero tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
