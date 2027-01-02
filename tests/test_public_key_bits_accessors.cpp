#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <cstddef>

using namespace BayerGroth;

int main()
{
    bool ok = true;

    // The accessors must expose exactly the documented key-acceptance
    // range: the README's "Security properties and limitations" section
    // and the isValidPublicKey contract state [256, 16384] (and a
    // generated key is rejected unless p has exactly securityParam bits
    // within the constructor's own 256..4096 sizing range). A behavior
    // test (bg12_publickey_validation_branches_test) exercises the
    // rejection paths themselves; this pins the exposed constants so a
    // silent cap change fails loudly.
    ok &= check(BayerGrothShuffle::minPublicKeyBits() == 256,
                "minPublicKeyBits() reports the documented 256-bit floor");
    ok &= check(BayerGrothShuffle::maxPublicKeyBits() == 16384,
                "maxPublicKeyBits() reports the documented 16384-bit ceiling");
    ok &= check(BayerGrothShuffle::minPublicKeyBits()
                    < BayerGrothShuffle::maxPublicKeyBits(),
                "key-bit bounds are ordered (min < max)");

    if (!ok) {
        return 1;
    }
    return 0;
}
