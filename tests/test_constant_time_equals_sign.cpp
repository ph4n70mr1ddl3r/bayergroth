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

    ok &= check(BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(0)),
                "0 == 0");
    ok &= check(BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(-1)),
                "-1 == -1");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(1)),
                "-1 != 1 (sign is part of the value)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(-1)),
                "1 != -1 (sign is part of the value)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(1)),
                "0 != 1");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(256)),
                "1 != 256 (length is part of the value)");

    std::cout << (ok ? "All constantTimeEquals sign tests passed"
                     : "ConstantTimeEquals sign tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
