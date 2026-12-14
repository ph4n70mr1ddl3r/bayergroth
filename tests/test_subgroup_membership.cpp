#include "bayer_groth_shuffle.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template <typename F>
bool throwsInvalidArgument(F&& f) {
    try {
        f();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

} // namespace

int main() {
    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;

    // p-1 == -1 (mod p) has multiplicative order 2: it lies in [1, p) but
    // NOT in the order-q subgroup the protocol operates in. Ciphertexts and
    // proof elements carrying it must be rejected, not silently processed.
    const mpz_class outside_subgroup = pk.p - 1;

    const Ciphertext ct = shuffler.encrypt(pk, mpz_class(5));
    Ciphertext bad_a = ct;
    bad_a.a = outside_subgroup;

    bool ok = true;

    // Sanity: the honest ciphertext still decrypts (a = g^r is a subgroup
    // member, b carries the message and is only range-checked).
    ok &= check(shuffler.decrypt(pk, key.sk, ct) == mpz_class(5),
                "honest ciphertext decrypts");

    ok &= check(throwsInvalidArgument([&] { (void)shuffler.decrypt(pk, key.sk, bad_a); }),
                "decrypt rejects a outside the order-q subgroup");
    ok &= check(throwsInvalidArgument([&] { (void)shuffler.reEncrypt(pk, bad_a, mpz_class(3)); }),
                "reEncrypt rejects a outside the order-q subgroup");

    // shuffle() and verify() must reject the same component in the input.
    std::vector<Ciphertext> input = {ct, shuffler.encrypt(pk, mpz_class(6))};
    std::vector<mpz_class> randomness = {mpz_class(7), mpz_class(11)};
    const std::vector<size_t> permutation = {1, 0};

    std::vector<Ciphertext> bad_input = input;
    bad_input[0].a = outside_subgroup;
    ok &= check(throwsInvalidArgument([&] {
                    ShuffleProof proof;
                    (void)shuffler.shuffle(pk, bad_input, randomness, permutation, proof);
                }),
                "shuffle rejects input a outside the order-q subgroup");

    ShuffleProof proof;
    const std::vector<Ciphertext> output =
        shuffler.shuffle(pk, input, randomness, permutation, proof);
    ok &= check(!shuffler.verify(pk, bad_input, output, permutation, proof),
                "verify rejects input a outside the order-q subgroup");

    std::vector<Ciphertext> bad_output = output;
    bad_output[1].a = outside_subgroup;
    ok &= check(!shuffler.verify(pk, input, bad_output, permutation, proof),
                "verify rejects output a outside the order-q subgroup");

    // Proof elements: commitments are powers of g/h, hence subgroup members.
    {
        ShuffleProof tampered = proof;
        tampered.A[0][1] = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects proof A entry outside the order-q subgroup");
    }
    {
        ShuffleProof tampered = proof;
        tampered.B[1][0] = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects proof B entry outside the order-q subgroup");
    }

    // D must equal A_ij * B_ij: replacing an entry with another in-subgroup
    // value (so subgroup membership alone passes) must still be rejected by
    // the entrywise binding.
    {
        ShuffleProof tampered = proof;
        tampered.D[0][1] = tampered.A[0][1]; // in-subgroup, but != A[0][1]*B[0][1] (unless B == 1)
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects D entry not equal to A_ij * B_ij");
    }

    std::cout << (ok ? "All subgroup-membership tests passed"
                     : "Subgroup-membership tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
