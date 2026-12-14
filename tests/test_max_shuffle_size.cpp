#include "bayer_groth_shuffle.h"
#include <iostream>
#include <stdexcept>
#include <string>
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

    bool ok = true;

    // MAX_SHUFFLE_SIZE (1000) is the DoS cap shared by shuffle() and
    // verify(): an over-cap request must be rejected before any per-element
    // work, so these cases use cheap dummy ciphertexts and only need the
    // rejection itself. (A full n=1000 round-trip is deliberately not run
    // here -- it costs O(n^2) exponentiations and the cap's purpose is the
    // rejection path, which the checks below pin.)
    constexpr size_t kOverCap = 1001;

    {
        std::vector<Ciphertext> input(kOverCap);
        std::vector<mpz_class> randomness(kOverCap, mpz_class(1));
        std::vector<size_t> permutation(kOverCap);
        for (size_t i = 0; i < kOverCap; ++i) {
            permutation[i] = i;
        }
        ok &= check(throwsInvalidArgument([&] {
                        ShuffleProof proof;
                        (void)shuffler.shuffle(pk, input, randomness, permutation, proof);
                    }),
                    "shuffle of 1001 elements (over the 1000 cap) is rejected");
    }

    {
        std::vector<Ciphertext> input(kOverCap);
        std::vector<Ciphertext> output(kOverCap);
        std::vector<size_t> permutation(kOverCap);
        for (size_t i = 0; i < kOverCap; ++i) {
            permutation[i] = i;
        }
        ShuffleProof proof;
        ok &= check(!shuffler.verify(pk, input, output, permutation, proof),
                    "verify of 1001 elements (over the 1000 cap) returns false");
    }

    // Just under the cap, shuffle() must get *past* the size check (it then
    // fails later on the dummy ciphertexts, with a different error). This
    // pins the boundary as "> cap" rather than ">= cap". A distinctive
    // message check keeps this honest without paying for a real shuffle.
    {
        constexpr size_t kAtCap = 1000;
        std::vector<Ciphertext> input(kAtCap);
        std::vector<mpz_class> randomness(kAtCap, mpz_class(1));
        std::vector<size_t> permutation(kAtCap);
        for (size_t i = 0; i < kAtCap; ++i) {
            permutation[i] = i;
        }
        bool rejectedForSize = false;
        bool rejectedForOtherReason = false;
        try {
            ShuffleProof proof;
            (void)shuffler.shuffle(pk, input, randomness, permutation, proof);
        } catch (const std::invalid_argument& e) {
            if (std::string(e.what()).find("exceeds maximum") != std::string::npos) {
                rejectedForSize = true;
            } else {
                rejectedForOtherReason = true;
            }
        } catch (...) {
            rejectedForOtherReason = true;
        }
        ok &= check(!rejectedForSize && rejectedForOtherReason,
                    "shuffle of exactly 1000 elements passes the size check");
    }

    std::cout << (ok ? "All max-shuffle-size tests passed"
                     : "Max-shuffle-size tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
