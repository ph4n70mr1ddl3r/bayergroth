#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <cstddef>

using namespace BayerGroth;

int main()
{
    bool ok = true;

    // The accessor must expose exactly the internal DoS cap that
    // test_max_shuffle_size pins behaviorally (shuffle throws for 1001,
    // verify fails closed), so callers can validate sizes against the same
    // constant instead of hardcoding it.
    ok &= check(BayerGrothShuffle::maxShuffleSize() == 1000,
                "maxShuffleSize() reports the documented 1000-element cap");
    ok &= check(BayerGrothShuffle::maxShuffleSize() > 0,
                "maxShuffleSize() is positive");

    if (!ok) {
        return 1;
    }
    return 0;
}
