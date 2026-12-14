#include "bayer_groth_shuffle.h"
#include <iostream>
#include <vector>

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
    bool ok = true;

    // Basic sanity.
    {
        unsigned char a[] = {1, 2, 3};
        unsigned char b[] = {1, 2, 3};
        unsigned char c[] = {1, 2, 4};
        ok &=
            check(BayerGrothShuffle::constantTimeEquals(a, 3, b, 3), "equal buffers compare equal");
        ok &= check(!BayerGrothShuffle::constantTimeEquals(a, 3, c, 3),
                    "different buffers compare different");
    }

    // Lengths differing by a multiple of 256 must not compare equal when the
    // overlapping bytes are all zero. The old implementation truncated
    // (a_len ^ b_len) to a single byte, so 256 ^ 512 == 768 folded to 0.
    {
        std::vector<unsigned char> a(256, 0);
        std::vector<unsigned char> b(512, 0);
        ok &= check(!BayerGrothShuffle::constantTimeEquals(a.data(), a.size(), b.data(), b.size()),
                    "zero-filled buffers with lengths 256 and 512 are not equal");
    }

    {
        std::vector<unsigned char> a; // length 0
        std::vector<unsigned char> b(256, 0);
        ok &= check(!BayerGrothShuffle::constantTimeEquals(a.data(), a.size(), b.data(), b.size()),
                    "empty buffer is not equal to 256 zero bytes");
    }

    // Non-zero case: different lengths with identical prefix bytes.
    {
        std::vector<unsigned char> a(256, 0x42);
        std::vector<unsigned char> b(512, 0x42);
        ok &= check(!BayerGrothShuffle::constantTimeEquals(a.data(), a.size(), b.data(), b.size()),
                    "same-prefix buffers with different lengths are not equal");
    }

    std::cout << (ok ? "All constant-time byte-equality tests passed"
                     : "constant-time byte-equality tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
