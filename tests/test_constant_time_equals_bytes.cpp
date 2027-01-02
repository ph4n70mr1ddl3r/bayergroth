#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <vector>

using namespace BayerGroth;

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

    // Regression: the absolute-length-difference invariant must hold in BOTH
    // argument orders. The old bytes overload computed `a_len - b_len`
    // (unsigned), so when b was the longer argument the length term wrapped to
    // a huge non-zero value and OR'd it into `result`, making the function
    // report inequality for equal-content buffers of equal length whenever
    // the shorter buffer was passed first (a_len < b_len). Pin both orders:
    // equal-length equal-content pairs must compare equal in either order,
    // and unequal-length pairs must compare different in either order.
    {
        unsigned char x[] = {7, 7, 7};
        unsigned char y[] = {7, 7, 7};
        ok &= check(BayerGrothShuffle::constantTimeEquals(x, 3, y, 3),
                    "equal buffers (x, y) order compares equal");
        ok &= check(BayerGrothShuffle::constantTimeEquals(y, 3, x, 3),
                    "equal buffers (y, x) order compares equal");

        unsigned char z[] = {7, 7, 7, 7};
        ok &= check(!BayerGrothShuffle::constantTimeEquals(x, 3, z, 4),
                    "length-differing buffers (short, long) order are not equal");
        ok &= check(!BayerGrothShuffle::constantTimeEquals(z, 4, x, 3),
                    "length-differing buffers (long, short) order are not equal");

        // Equal content, equal length, but second argument strictly longer
        // with a zero tail: content must still be unequal only via the
        // length term, not via a wrapped subtraction.
        std::vector<unsigned char> a(4, 0x11);
        std::vector<unsigned char> b(4, 0x11);
        ok &= check(BayerGrothShuffle::constantTimeEquals(a.data(), a.size(), b.data(), b.size()),
                    "4-byte equal buffers compare equal");
    }

    std::cout << (ok ? "All constant-time byte-equality tests passed"
                     : "constant-time byte-equality tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
