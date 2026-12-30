#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>

using namespace BayerGroth;

int main()
{
    bool ok = true;

    ok &= check(BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(0)), "0 == 0");
    ok &= check(BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(-1)), "-1 == -1");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(1)),
                "-1 != 1 (sign is part of the value)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(-1)),
                "1 != -1 (sign is part of the value)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(1)), "0 != 1");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(256)),
                "1 != 256 (length is part of the value)");
    ok &= check(BayerGrothShuffle::constantTimeEquals(mpz_class(-256), mpz_class(-256)),
                "-256 == -256");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(-256), mpz_class(256)),
                "-256 != 256 (magnitude matches, sign differs)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(0)),
                "-1 != 0 (sign vs zero)");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(-1)),
                "0 != -1 (zero vs sign)");

    std::cout << (ok ? "All constantTimeEquals sign tests passed"
                     : "ConstantTimeEquals sign tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
