#include "crypto_utils.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

template <typename F>
bool throwsInvalidArgument(F&& f) {
    try {
        f();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

} // namespace

int main() {
    bool ok = true;

    // A null buffer with a non-zero size has no bytes that could be
    // cleared. secureClearBytes must fail loudly instead of returning as
    // if size bytes of secret material had been wiped: a caller that
    // passes a null pointer by mistake (e.g. .data() of the wrong,
    // empty container) would otherwise go on believing its secret is
    // gone from memory while the real buffer still holds it. This
    // mirrors the contract of the sibling (buffer, size) helper
    // getRandomBytesFromDevice in the same header.
    ok &= check(throwsInvalidArgument([] { secureClearBytes(nullptr, 32); }),
                "nullptr buffer with size 32 throws std::invalid_argument");
    ok &= check(throwsInvalidArgument([] { secureClearBytes(nullptr, 1); }),
                "nullptr buffer with size 1 throws std::invalid_argument");

    // Null with size 0 clears nothing, so it stays a no-op (an empty
    // std::vector's data() may be nullptr).
    {
        bool threw = false;
        try {
            secureClearBytes(nullptr, 0);
        } catch (...) {
            threw = true;
        }
        ok &= check(!threw, "nullptr buffer with size 0 is a no-op");
    }

    // A valid buffer is actually wiped: every byte must be zeroed.
    {
        std::vector<unsigned char> buffer(32, 0xAA);
        secureClearBytes(buffer.data(), buffer.size());
        ok &= check(std::all_of(buffer.begin(), buffer.end(),
                                [](unsigned char b) { return b == 0; }),
                    "a valid buffer is wiped to zero");
    }

    // The size is respected: clearing a prefix leaves the rest alone,
    // and clearing 0 bytes of a valid buffer changes nothing.
    {
        std::vector<unsigned char> buffer(8, 0xAA);
        secureClearBytes(buffer.data(), 0);
        ok &= check(std::all_of(buffer.begin(), buffer.end(),
                                [](unsigned char b) { return b == 0xAA; }),
                    "clearing a valid buffer with size 0 changes nothing");
        secureClearBytes(buffer.data(), 4);
        ok &= check(std::all_of(buffer.begin(), buffer.begin() + 4,
                                [](unsigned char b) { return b == 0; }) &&
                        std::all_of(buffer.begin() + 4, buffer.end(),
                                    [](unsigned char b) { return b == 0xAA; }),
                    "only the first size bytes are wiped");
    }

    std::cout << (ok ? "All secureClearBytes null-buffer tests passed"
                     : "secureClearBytes null-buffer tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
