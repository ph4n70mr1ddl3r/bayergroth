#ifndef BG12_TEST_SUPPORT_H
#define BG12_TEST_SUPPORT_H

// Shared by every tests/test_*.cpp: print one PASS/FAIL line and return the
// condition, so tests accumulate `ok &= check(...)` and exit nonzero on any
// failure. Header-only (inline) -- the test CMake glob builds each
// tests/test_*.cpp as its own executable linking bg12_core, and this header
// is found via the tests/ include directory added for test targets.

#include <iostream>

inline bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

#endif // BG12_TEST_SUPPORT_H
