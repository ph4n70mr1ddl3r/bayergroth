#include "bayer_groth_shuffle.h"
#include <iostream>
#include <utility>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    // Move-construction must clear the source's secret key: a default
    // mpz_class move would leave a full copy of sk in the source object.
    {
        BayerGrothShuffle shuffler(256);
        KeyPair source = shuffler.generateKeyPair();
        const mpz_class original_sk = source.sk;
        const mpz_class original_p = source.pk.p;

        KeyPair moved(std::move(source));
        ok &= check(moved.sk == original_sk,
                    "move-constructed KeyPair carries the secret key");
        ok &= check(source.sk == mpz_class(0),
                    "moved-from KeyPair has its secret key cleared");
        ok &= check(moved.pk.p == original_p,
                    "move-constructed KeyPair carries the public key");
    }

    // Move-assignment must clear both the overwritten destination's old
    // secret and the source's secret.
    {
        BayerGrothShuffle shuffler(256);
        KeyPair source = shuffler.generateKeyPair();
        const mpz_class source_sk = source.sk;

        KeyPair dest = shuffler.generateKeyPair();
        const mpz_class dest_sk_before = dest.sk;

        dest = std::move(source);
        ok &= check(dest.sk == source_sk,
                    "move-assigned KeyPair carries the source secret key");
        ok &= check(dest.sk != dest_sk_before,
                    "move-assignment replaced the destination secret key");
        ok &= check(source.sk == mpz_class(0),
                    "move-assignment clears the source secret key");
    }

    // Self-move-assignment must be a no-op (secret survives).
    {
        BayerGrothShuffle shuffler(256);
        KeyPair key = shuffler.generateKeyPair();
        const mpz_class sk_before = key.sk;

        KeyPair& self = key;
        self = std::move(key);
        ok &= check(key.sk == sk_before,
                    "self move-assignment leaves the secret key intact");
    }

    std::cout << (ok ? "All KeyPair move tests passed"
                     : "KeyPair move tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
