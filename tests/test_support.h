#ifndef BG12_TEST_SUPPORT_H
#define BG12_TEST_SUPPORT_H

// Shared by every tests/test_*.cpp: print one PASS/FAIL line and return the
// condition, so tests accumulate `ok &= check(...)` and exit nonzero on any
// failure, plus throwsAs<E>() for "this call throws E (or a subclass)"
// assertions.
// Header-only (inline) -- the test CMake glob builds each tests/test_*.cpp
// as its own executable linking bg12_core, and this header is found via
// the tests/ include directory added for test targets.

#include <iostream>
#include <type_traits>
#include <utility>

inline bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

// True iff invoking f() throws an exception of type E (or derived from E);
// any other exception, or no exception, is false. The decltype guard keeps
// the returned value of value-returning expressions (e.g.
// `throwsAs<std::invalid_argument>([] { return modInv(0, 7); })`) alive
// until the catch decision is made, instead of discarding it unbalanced.
template<typename E, typename F>
bool throwsAs(F &&f)
{
    try {
        if constexpr (std::is_void_v<std::invoke_result_t<F &>>) {
            f();
        } else {
            const auto sink = f();
            (void) sink;
        }
    } catch (const E &) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

#endif // BG12_TEST_SUPPORT_H
