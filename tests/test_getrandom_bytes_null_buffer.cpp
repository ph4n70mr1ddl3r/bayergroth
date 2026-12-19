#include "crypto_utils.h"

#include "test_support.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <vector>

int main()
{
    bool ok = true;

    // A null buffer with a non-zero size can never be filled. The function
    // must fail loudly instead of returning as if size random bytes had
    // been written: a caller that ignores the failure would go on to use
    // whatever bytes were already in its buffer (uninitialized or zero)
    // as if they were CSPRNG output.
    ok &= check(throwsAs<std::invalid_argument>([] { getRandomBytesFromDevice(nullptr, 5); }),
                "nullptr buffer with size 5 throws std::invalid_argument");
    ok &= check(throwsAs<std::invalid_argument>([] { getRandomBytesFromDevice(nullptr, 1); }),
                "nullptr buffer with size 1 throws std::invalid_argument");

    // Null with size 0 requests no bytes at all, so it stays a no-op
    // (an empty std::vector's data() may be nullptr).
    {
        bool threw = false;
        try {
            getRandomBytesFromDevice(nullptr, 0);
        } catch (...) {
            threw = true;
        }
        ok &= check(!threw, "nullptr buffer with size 0 is a no-op");
    }

    // Size 0 with a valid non-null buffer must leave it untouched.
    {
        std::vector<unsigned char> untouched(8, 0xAA);
        getRandomBytesFromDevice(untouched.data(), 0);
        ok &= check(std::all_of(untouched.begin(), untouched.end(),
                                [](unsigned char b) { return b == 0xAA; }),
                    "a non-null buffer with size 0 is left unchanged");
    }

    // A valid buffer is still filled: 32 requested bytes must not survive
    // as the sentinel pattern they were pre-filled with.
    {
        std::vector<unsigned char> buffer(32, 0xAA);
        getRandomBytesFromDevice(buffer.data(), buffer.size());
        ok &= check(
            std::any_of(buffer.begin(), buffer.end(), [](unsigned char b) { return b != 0xAA; }),
            "a valid buffer is filled with random bytes");
    }

    // The vector overload keeps its contract: size 0 yields an empty
    // vector, and a positive size yields that many fresh bytes.
    {
        ok &= check(getRandomBytesFromDevice(0).empty(),
                    "vector overload with size 0 returns an empty vector");
        const std::vector<unsigned char> buffer = getRandomBytesFromDevice(16);
        ok &= check(buffer.size() == 16, "vector overload returns the requested size");
    }

    std::cout << (ok ? "All getRandomBytesFromDevice null-buffer tests passed"
                     : "getRandomBytesFromDevice null-buffer tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
