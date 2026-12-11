#include "bayer_groth_shuffle.h"
#include <algorithm>
#include <climits>
#include <iostream>
#include <random>
#include <set>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;
    std::mt19937_64 rng(42);

    // n == 0 yields an empty permutation (not an error): shuffling an empty
    // deck is rejected by shuffle() itself, so this is just a convenience.
    {
        auto perm = BayerGrothShuffle::generatePermutation(0, rng);
        ok &= check(perm.empty(), "generatePermutation(0) is empty");
    }

    // Ordinary sizes produce a bijection on [0, n).
    {
        const size_t n = 52;
        auto perm = BayerGrothShuffle::generatePermutation(n, rng);
        bool is_bijection = perm.size() == n;
        if (is_bijection) {
            std::set<size_t> seen(perm.begin(), perm.end());
            is_bijection = seen.size() == n && *seen.begin() == 0 && *seen.rbegin() == n - 1;
        }
        ok &= check(is_bijection, "generatePermutation(52) is a bijection on [0, 52)");
    }

    // n > INT_MAX must throw rather than silently return an empty vector:
    // a silently empty permutation surfaces later as a confusing
    // size-mismatch error in shuffle(), far from the actual mistake.
    {
        bool threw = false;
        try {
            (void)BayerGrothShuffle::generatePermutation(
                static_cast<size_t>(INT_MAX) + 1, rng);
        } catch (const std::invalid_argument&) {
            threw = true;
        } catch (...) {
            threw = false;
        }
        ok &= check(threw, "generatePermutation(INT_MAX + 1) throws invalid_argument");
    }

    std::cout << (ok ? "All generatePermutation-limit tests passed"
                     : "generatePermutation-limit tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
