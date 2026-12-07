#include "bayer_groth_shuffle.h"
#include <iostream>
using namespace BayerGroth;
int main(){
    bool ok=true;
    ok &= BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(0));
    ok &= BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(-1));
    ok &= !BayerGrothShuffle::constantTimeEquals(mpz_class(-1), mpz_class(1));
    ok &= !BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(-1));
    ok &= !BayerGrothShuffle::constantTimeEquals(mpz_class(0), mpz_class(1));
    ok &= !BayerGrothShuffle::constantTimeEquals(mpz_class(1), mpz_class(256));
    std::cout << (ok ? "OK":"BAD") << std::endl;
    return ok?0:1;
}
