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

mpz_class hex(const char* value) {
    return mpz_class(value, 16);
}

} // namespace

int main() {
    std::mt19937_64 rng(20261215);
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;

    const std::vector<Ciphertext> noCiphertexts;

    bool ok = true;

    // The challenge must be deterministic for an identical transcript.
    {
        ShuffleProof proof;
        proof.A = {{hex("0102"), mpz_class(3)}};
        const std::vector<size_t> perm = {0, 1};
        ok &= check(shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, proof) ==
                    shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, proof),
                    "challenge is deterministic for identical proofs");
    }

    // Every hashed value must be individually framed. Without framing,
    // [0x0102, 0x03] and [0x01, 0x0203] concatenate to the same bytes
    // (01 02 03), so two different A matrices share a challenge.
    {
        ShuffleProof p1;
        ShuffleProof p2;
        p1.A = {{hex("0102"), mpz_class(3)}};
        p2.A = {{mpz_class(1), hex("0203")}};
        ok &= check(p1.A[0][0] != p2.A[0][0] || p1.A[0][1] != p2.A[0][1],
                    "setup: the two A matrices differ");
        const std::vector<size_t> perm = {0, 1};
        ok &= check(shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, p1) !=
                    shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, p2),
                    "re-splitting bytes across A entries changes the challenge");
    }

    // The sign must be committed: mpz_export only emits the magnitude, so
    // -5 and 5 would otherwise hash identically.
    {
        ShuffleProof p1;
        ShuffleProof p2;
        p1.A = {{mpz_class(-5)}};
        p2.A = {{mpz_class(5)}};
        const std::vector<size_t> perm = {0};
        ok &= check(shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, p1) !=
                    shuffler.computeChallenge(pk, noCiphertexts, noCiphertexts, perm, p2),
                    "values differing only in sign hash differently");
    }

    // Ciphertext components are hashed the same way and must be framed too.
    {
        std::vector<Ciphertext> in1(1);
        std::vector<Ciphertext> in2(1);
        in1[0].a = hex("0102");
        in1[0].b = mpz_class(3);
        in2[0].a = mpz_class(1);
        in2[0].b = hex("0203");

        ShuffleProof proof;
        proof.A = {{mpz_class(1)}};
        const std::vector<size_t> perm = {0};
        ok &= check(shuffler.computeChallenge(pk, in1, noCiphertexts, perm, proof) !=
                    shuffler.computeChallenge(pk, in2, noCiphertexts, perm, proof),
                    "ciphertext components are committed individually");
    }

    std::cout << (ok ? "All challenge-binding tests passed"
                     : "Challenge-binding tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
