#include "bayer_groth_shuffle.h"
#include <iostream>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

// Reference implementations: full canonicalization, no fast path. The
// optimized modAdd/modSub must agree with these on every input class.
mpz_class refModAdd(const mpz_class &a, const mpz_class &b, const mpz_class &mod)
{
    mpz_class r = (a + b) % mod;
    if (r < 0)
        r += mod;
    return r;
}

mpz_class refModSub(const mpz_class &a, const mpz_class &b, const mpz_class &mod)
{
    mpz_class r = (a - b) % mod;
    if (r < 0)
        r += mod;
    return r;
}

} // namespace

int main()
{
    bool ok = true;

    const mpz_class mods[] = {mpz_class(7), mpz_class(97),
                              mpz_class("123456789012345678901234567890")};
    // In-range operands exercise the fast path; out-of-range and negative
    // operands exercise the canonicalizing fallback. Both must agree with
    // the reference.
    const mpz_class vals[] = {mpz_class(0),
                              mpz_class(1),
                              mpz_class(2),
                              mpz_class(6),
                              mpz_class(96),
                              mpz_class(97),
                              mpz_class(100),
                              mpz_class(-1),
                              mpz_class(-7),
                              mpz_class(-100),
                              mpz_class("98765432109876543210"),
                              mpz_class("-98765432109876543210")};

    bool all_ok = true;
    for (const auto &mod : mods) {
        for (const auto &a : vals) {
            for (const auto &b : vals) {
                if (BayerGrothShuffle::modAdd(a, b, mod) != refModAdd(a, b, mod)) {
                    all_ok = false;
                    std::cout << "    modAdd mismatch: a=" << a << " b=" << b << " mod=" << mod
                              << std::endl;
                }
                if (BayerGrothShuffle::modSub(a, b, mod) != refModSub(a, b, mod)) {
                    all_ok = false;
                    std::cout << "    modSub mismatch: a=" << a << " b=" << b << " mod=" << mod
                              << std::endl;
                }
            }
        }
    }
    ok &= check(all_ok, "modAdd/modSub fast paths match the canonical reference");

    // Degenerate moduli stay 0 (documented contract, unchanged by the fast
    // paths).
    ok &= check(BayerGrothShuffle::modAdd(mpz_class(1), mpz_class(2), mpz_class(0)) == 0 &&
                    BayerGrothShuffle::modSub(mpz_class(1), mpz_class(2), mpz_class(0)) == 0 &&
                    BayerGrothShuffle::modAdd(mpz_class(1), mpz_class(2), mpz_class(-7)) == 0 &&
                    BayerGrothShuffle::modSub(mpz_class(1), mpz_class(2), mpz_class(-7)) == 0,
                "non-positive modulus yields 0");

    std::cout << (ok ? "All mod fast-path tests passed" : "Mod fast-path tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
