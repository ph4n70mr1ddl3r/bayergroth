#include "bayer_groth_shuffle.h"
#include <functional>
#include <iostream>
#include <stdexcept>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

bool throwsInvalidArgument(const std::function<void()> &fn)
{
    try {
        fn();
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

    BayerGrothShuffle shuffler(256);

    // The draw range is [0, limit), which is empty for limit <= 0: there is
    // no value a correct implementation could return. The old code returned
    // a deterministic 0 for every non-positive limit, presenting it as a
    // secure random draw. A caller that miscomputes its limit (e.g. a
    // zero subgroup order) would then silently operate on constant
    // randomness instead of failing; internally, getRandomExponent's
    // redraw-on-zero loop would spin forever on limit <= 1. Like
    // modInv/modDiv, this throwing helper must reject the degenerate
    // limit with std::invalid_argument.
    ok &= check(
        throwsInvalidArgument([] { (void) BayerGrothShuffle::getSecureRandom(mpz_class(0)); }),
        "getSecureRandom(0) throws invalid_argument instead of returning 0");
    ok &= check(
        throwsInvalidArgument([] { (void) BayerGrothShuffle::getSecureRandom(mpz_class(-100)); }),
        "getSecureRandom(-100) throws invalid_argument instead of returning 0");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.generateRandomNumber(mpz_class(0)); }),
                "generateRandomNumber(0) throws invalid_argument");
    ok &= check(throwsInvalidArgument([&] { (void) shuffler.generateRandomNumber(mpz_class(-1)); }),
                "generateRandomNumber(-1) throws invalid_argument");

    // limit == 1 is not degenerate: [0, 1) contains exactly one value.
    ok &= check(BayerGrothShuffle::getSecureRandom(mpz_class(1)) == mpz_class(0),
                "getSecureRandom(1) returns the only value in [0, 1)");

    // Ordinary limits are unaffected by the guard.
    bool in_range = true;
    for (int i = 0; i < 200; ++i) {
        const mpz_class v2 = BayerGrothShuffle::getSecureRandom(mpz_class(2));
        const mpz_class v100 = BayerGrothShuffle::getSecureRandom(mpz_class(100));
        if (v2 < mpz_class(0) || v2 >= mpz_class(2) || v100 < mpz_class(0) ||
            v100 >= mpz_class(100)) {
            in_range = false;
            break;
        }
    }
    ok &= check(in_range, "getSecureRandom(2) and getSecureRandom(100) stay in range");

    std::cout << (ok ? "All degenerate-limit secure-random tests passed"
                     : "Degenerate-limit secure-random tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
