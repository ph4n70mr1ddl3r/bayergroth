#include "bayer_groth_shuffle.h"
#include <iostream>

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

    unsigned char buf[] = {1, 2, 3};
    unsigned char same[] = {1, 2, 3};

    // A null buffer with a zero length is a valid empty buffer (this is what
    // an empty std::vector's data() may return), so two empty buffers --
    // null or not -- must compare equal.
    ok &= check(BayerGrothShuffle::constantTimeEquals(nullptr, 0, nullptr, 0),
                "nullptr with length 0 equals nullptr with length 0");
    ok &= check(BayerGrothShuffle::constantTimeEquals(nullptr, 0, buf, 0),
                "nullptr with length 0 equals a buffer with length 0");
    ok &= check(BayerGrothShuffle::constantTimeEquals(buf, 0, nullptr, 0),
                "a buffer with length 0 equals nullptr with length 0");

    // A null buffer with a non-zero length cannot be read: it must compare
    // unequal instead of dereferencing the null pointer. This helper is
    // noexcept, so the dereference is unrecoverable UB (a crash), not a
    // catchable exception.
    ok &= check(!BayerGrothShuffle::constantTimeEquals(nullptr, 3, buf, 3),
                "nullptr with length 3 is rejected instead of crashing");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(buf, 3, nullptr, 3),
                "nullptr with length 3 (right operand) is rejected instead of crashing");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(nullptr, 3, nullptr, 3),
                "two null buffers with length 3 are not equal");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(nullptr, 0, buf, 3),
                "empty nullptr is not equal to a 3-byte buffer");
    ok &= check(!BayerGrothShuffle::constantTimeEquals(buf, 3, nullptr, 0),
                "a 3-byte buffer is not equal to empty nullptr");

    // Sanity: non-null buffers are unaffected by the guard.
    ok &= check(BayerGrothShuffle::constantTimeEquals(buf, 3, same, 3),
                "equal non-null buffers still compare equal");

    std::cout << (ok ? "All constant-time null-buffer tests passed"
                     : "Constant-time null-buffer tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
