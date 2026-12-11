#include "bayer_groth_shuffle.h"
#include <iostream>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    BayerGrothShuffle shuffler(256);
    KeyPair key = shuffler.generateKeyPair();

    Ciphertext ct = shuffler.encrypt(key.pk, mpz_class(42));

    // r = 0 multiplies both components by g^0 = h^0 = 1: the ciphertext is
    // returned unchanged (documented behavior of the [0, q) domain).
    Ciphertext same = shuffler.reEncrypt(key.pk, ct, mpz_class(0));
    ok &= check(same.a == ct.a && same.b == ct.b,
                "reEncrypt with r=0 returns the ciphertext unchanged");

    // Any nonzero r must change a (g^r != 1 for 0 < r < q in a prime-order
    // group) while preserving the plaintext.
    Ciphertext changed = shuffler.reEncrypt(key.pk, ct, mpz_class(7));
    ok &= check(changed.a != ct.a,
                "reEncrypt with r>0 changes the a component");
    ok &= check(shuffler.decrypt(key.pk, key.sk, changed) ==
                    shuffler.decrypt(key.pk, key.sk, ct),
                "reEncrypt preserves the plaintext");

    std::cout << (ok ? "All re-encryption determinism tests passed"
                     : "Re-encryption determinism tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
