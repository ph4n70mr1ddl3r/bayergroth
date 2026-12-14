#include "bayer_groth_shuffle.h"
#include <iostream>
#include <stdexcept>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template <typename F>
bool throwsInvalidArgument(F&& f) {
    try {
        const mpz_class sink = f();
        (void)sink;
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
    }
    return false;
}

template <typename F>
bool throwsRuntimeError(F&& f) {
    try {
        const mpz_class sink = f();
        (void)sink;
    } catch (const std::runtime_error&) {
        return true;
    } catch (...) {
    }
    return false;
}

} // namespace

int main() {
    bool ok = true;

    // modInv positive path: a * a^-1 == 1 (mod m), including a negative
    // operand (canonicalized) and the degenerate modulus 1 (only residue 0).
    {
        const mpz_class inv3 = BayerGrothShuffle::modInv(3, 7);
        ok &= check(inv3 == 5 && BayerGrothShuffle::modMul(3, inv3, 7) == 1,
                    "modInv(3, 7) == 5 and 3*5 == 1 (mod 7)");
        const mpz_class inv_neg = BayerGrothShuffle::modInv(-3, 7);
        ok &= check(inv_neg == 2 && BayerGrothShuffle::modMul(-3, inv_neg, 7) == 1,
                    "modInv(-3, 7) == 2 (canonical residue)");
        ok &= check(BayerGrothShuffle::modInv(2, 1) == 0,
                    "modInv(x, 1) == 0 (the only residue class)");
    }

    // modInv failures: zero operand and non-positive modulus are invalid
    // arguments; a non-invertible pair (gcd != 1) is a runtime error.
    {
        ok &= check(throwsInvalidArgument([] { return BayerGrothShuffle::modInv(0, 7); }),
                    "modInv(0, 7) throws std::invalid_argument");
        ok &= check(throwsInvalidArgument([] { return BayerGrothShuffle::modInv(1, 0); }),
                    "modInv(1, 0) throws std::invalid_argument");
        ok &= check(throwsInvalidArgument([] { return BayerGrothShuffle::modInv(1, -7); }),
                    "modInv(1, -7) throws std::invalid_argument");
        ok &= check(throwsRuntimeError([] { return BayerGrothShuffle::modInv(2, 4); }),
                    "modInv(2, 4) throws std::runtime_error (no inverse)");
        ok &= check(throwsRuntimeError([] { return BayerGrothShuffle::modInv(6, 9); }),
                    "modInv(6, 9) throws std::runtime_error (gcd 3)");
    }

    // modDiv positive path: a / b == a * b^-1 (mod m), canonicalized.
    {
        ok &= check(BayerGrothShuffle::modDiv(5, 3, 7) == 4,
                    "modDiv(5, 3, 7) == 4 (5*5 mod 7)");
        ok &= check(BayerGrothShuffle::modDiv(-5, 3, 7) == 3,
                    "modDiv(-5, 3, 7) canonicalizes to 3");
        ok &= check(BayerGrothShuffle::modDiv(8, 2, 7) == 4,
                    "modDiv(8, 2, 7) == 4");
    }

    // modDiv failures mirror modInv: zero divisor / bad modulus are invalid
    // arguments, a non-invertible divisor is a runtime error.
    {
        ok &= check(throwsInvalidArgument([] { return BayerGrothShuffle::modDiv(1, 0, 7); }),
                    "modDiv(1, 0, 7) throws std::invalid_argument");
        ok &= check(throwsInvalidArgument([] { return BayerGrothShuffle::modDiv(1, 1, 0); }),
                    "modDiv(1, 1, 0) throws std::invalid_argument");
        ok &= check(throwsRuntimeError([] { return BayerGrothShuffle::modDiv(1, 2, 4); }),
                    "modDiv(1, 2, 4) throws std::runtime_error (no inverse)");
    }

    std::cout << (ok ? "All modInv/modDiv tests passed"
                     : "modInv/modDiv tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
