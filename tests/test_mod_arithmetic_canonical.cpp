#include "bayer_groth_shuffle.h"
#include <iostream>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main()
{
    const mpz_class mod(7);
    bool ok = true;

    // Every modular helper must return the canonical residue in [0, mod).
    // modAdd/modSub already normalize; modMul must too.
    ok &= check(BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(1), mod) == mpz_class(2),
                "modMul(-5, 1, 7) is the canonical residue 2");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(5), mpz_class(-3), mod) == mpz_class(6),
                "modMul(5, -3, 7) is the canonical residue 6");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(-3), mod) == mpz_class(1),
                "modMul(-5, -3, 7) is the canonical residue 1");

    // Non-negative operands must be unaffected by the fix.
    ok &= check(BayerGrothShuffle::modMul(mpz_class(5), mpz_class(3), mod) == mpz_class(1),
                "modMul(5, 3, 7) still equals 1");

    // modMul must agree with modAdd/modSub for the same mathematical value.
    ok &= check(BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(1), mod) ==
                    BayerGrothShuffle::modSub(mpz_class(0), mpz_class(5), mod),
                "modMul(-5, 1, 7) agrees with modSub(0, 5, 7)");
    ok &= check(BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(1), mod) ==
                    BayerGrothShuffle::modAdd(mpz_class(0), mpz_class(-5), mod),
                "modMul(-5, 1, 7) agrees with modAdd(0, -5, 7)");

    // A negative residue is not equal to its canonical form, so an
    // un-normalized modMul result silently breaks equality checks.
    ok &= check(BayerGrothShuffle::constantTimeEquals(
                    BayerGrothShuffle::modMul(mpz_class(-5), mpz_class(1), mod), mpz_class(2)),
                "modMul result compares equal to its canonical residue");

    // modExp must agree: GMP's mpz_powm already canonicalizes a negative
    // base, so (-5)^2 mod 7 == 4 and (-5)^3 mod 7 == 1. Returning 0 here (the
    // old behavior) silently disagreed with every other helper.
    ok &= check(BayerGrothShuffle::modExp(mpz_class(-5), mpz_class(2), mod) == mpz_class(4),
                "modExp(-5, 2, 7) is the canonical residue 4");
    ok &= check(BayerGrothShuffle::modExp(mpz_class(-5), mpz_class(3), mod) == mpz_class(1),
                "modExp(-5, 3, 7) is the canonical residue 1");
    ok &= check(BayerGrothShuffle::modExp(mpz_class(2), mpz_class(3), mod) == mpz_class(1),
                "modExp(2, 3, 7) still equals 1");

    // A negative exponent has no canonical meaning here: modExp returns
    // the documented 0 sentinel (matching non-positive-modulus behavior)
    // instead of trapping or silently inverting.
    ok &= check(BayerGrothShuffle::modExp(mpz_class(2), mpz_class(-1), mod) == mpz_class(0),
                "modExp with a negative exponent returns 0");

    // modDiv delegates to modMul, so a negative numerator must normalize too.
    ok &= check(BayerGrothShuffle::modDiv(mpz_class(-3), mpz_class(5), mod) == mpz_class(5),
                "modDiv(-3, 5, 7) is the canonical residue 5");

    std::cout << (ok ? "All modular-arithmetic canonicalization tests passed"
                     : "Modular-arithmetic canonicalization tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
