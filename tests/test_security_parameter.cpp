#include "bayer_groth_shuffle.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template<typename F>
bool throwsInvalidArgument(F &&f)
{
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

} // namespace

int main()
{
    bool ok = true;

    // Constructor bounds: [256, 4096] accepted, anything outside rejected.
    ok &= check(throwsInvalidArgument([] {
                    BayerGrothShuffle bad(255);
                    (void) bad;
                }),
                "security parameter 255 is rejected");
    ok &= check(throwsInvalidArgument([] {
                    BayerGrothShuffle bad(4097);
                    (void) bad;
                }),
                "security parameter 4097 is rejected");
    ok &= check(throwsInvalidArgument([] {
                    BayerGrothShuffle bad(0);
                    (void) bad;
                }),
                "security parameter 0 is rejected");
    ok &= check(throwsInvalidArgument([] {
                    BayerGrothShuffle bad(-256);
                    (void) bad;
                }),
                "negative security parameter is rejected");

    bool constructed = true;
    try {
        BayerGrothShuffle lo(256);
        BayerGrothShuffle hi(4096); // construction only; no 4096-bit keygen here
        (void) lo;
        (void) hi;
    } catch (...) {
        constructed = false;
    }
    ok &= check(constructed, "security parameters 256 and 4096 construct");

    // A non-default size end to end: keygen must produce exactly
    // securityParam-bit p and (securityParam-1)-bit q, and encrypt/decrypt
    // plus a verified shuffle must round-trip at that size.
    {
        BayerGrothShuffle shuffler(512);
        const KeyPair key = shuffler.generateKeyPair();
        const PublicKey &pk = key.pk;

        ok &= check(mpz_sizeinbase(pk.p.get_mpz_t(), 2) == 512,
                    "512-bit keygen: p has exactly 512 bits");
        ok &= check(mpz_sizeinbase(pk.q.get_mpz_t(), 2) == 511,
                    "512-bit keygen: q has exactly 511 bits");

        std::vector<Ciphertext> input;
        for (int m = 1; m <= 3; ++m) {
            input.push_back(shuffler.encrypt(pk, mpz_class(m)));
        }
        const std::vector<size_t> permutation = {2, 0, 1};
        std::vector<mpz_class> randomness(3);
        for (auto &r : randomness) {
            r = shuffler.generateRandomNumber(pk.q);
        }

        ShuffleProof proof;
        const std::vector<Ciphertext> output =
            shuffler.shuffle(pk, input, randomness, permutation, proof);
        ok &= check(shuffler.verify(pk, input, output, permutation, proof),
                    "512-bit shuffle proof verifies");

        ok &= check(shuffler.decrypt(pk, key.sk, output[0]) == mpz_class(3) &&
                        shuffler.decrypt(pk, key.sk, output[1]) == mpz_class(1) &&
                        shuffler.decrypt(pk, key.sk, output[2]) == mpz_class(2),
                    "512-bit shuffled ciphertexts decrypt to the permuted messages");
    }

    std::cout << (ok ? "All security-parameter tests passed" : "Security-parameter tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
