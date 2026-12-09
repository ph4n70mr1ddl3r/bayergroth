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

    // modAdd/modSub/modMul are public helpers marked noexcept. Computing
    // `result %= mod` with mod == 0 raises SIGFPE (integer division by zero),
    // which kills the process and cannot be caught. Their siblings already
    // handle a degenerate modulus: modExp returns 0, modInv/modDiv throw.
    // They must not crash.
    ok &= check(BayerGrothShuffle::modAdd(mpz_class(1), mpz_class(2), mpz_class(0)) ==
                    mpz_class(0),
                "modAdd with modulus 0 returns 0 instead of trapping");
    ok &= check(BayerGrothShuffle::modSub(mpz_class(1), mpz_class(2), mpz_class(0)) ==
                    mpz_class(0),
                "modSub with modulus 0 returns 0 instead of trapping");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(1), mpz_class(2), mpz_class(0)) ==
                    mpz_class(0),
                "modMul with modulus 0 returns 0 instead of trapping");

    // A negative modulus is just as meaningless; agree with modExp, which
    // rejects mod <= 0, so every noexcept helper behaves the same.
    ok &= check(BayerGrothShuffle::modAdd(mpz_class(1), mpz_class(2), mpz_class(-7)) ==
                    mpz_class(0),
                "modAdd with negative modulus agrees with modExp");
    ok &= check(BayerGrothShuffle::modSub(mpz_class(1), mpz_class(2), mpz_class(-7)) ==
                    mpz_class(0),
                "modSub with negative modulus agrees with modExp");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(1), mpz_class(2), mpz_class(-7)) ==
                    mpz_class(0),
                "modMul with negative modulus agrees with modExp");
    ok &= check(BayerGrothShuffle::modExp(mpz_class(2), mpz_class(3), mpz_class(-7)) ==
                    mpz_class(0),
                "modExp with negative modulus returns 0");

    // The throwing helpers keep rejecting a zero modulus.
    {
        bool threw = false;
        try {
            (void)BayerGrothShuffle::modInv(mpz_class(3), mpz_class(0));
        } catch (const std::exception&) {
            threw = true;
        }
        ok &= check(threw, "modInv with modulus 0 still throws");
    }
    {
        bool threw = false;
        try {
            (void)BayerGrothShuffle::modDiv(mpz_class(3), mpz_class(1), mpz_class(0));
        } catch (const std::exception&) {
            threw = true;
        }
        ok &= check(threw, "modDiv with modulus 0 still throws");
    }

    // Regular moduli must be unaffected by the guard.
    ok &= check(BayerGrothShuffle::modAdd(mpz_class(5), mpz_class(3), mpz_class(7)) ==
                    mpz_class(1),
                "modAdd(5, 3, 7) == 1");
    ok &= check(BayerGrothShuffle::modSub(mpz_class(5), mpz_class(3), mpz_class(7)) ==
                    mpz_class(2),
                "modSub(5, 3, 7) == 2");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(5), mpz_class(3), mpz_class(7)) ==
                    mpz_class(1),
                "modMul(5, 3, 7) == 1");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(1), mpz_class(7)) ==
                    mpz_class(2),
                "modMul(-5, 1, 7) stays canonical");
    ok &= check(BayerGrothShuffle::modAdd(mpz_class(5), mpz_class(3), mpz_class(1)) ==
                    mpz_class(0),
                "modAdd with modulus 1 is 0");

    std::cout << (ok ? "All degenerate-modulus tests passed"
                     : "Degenerate-modulus tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
