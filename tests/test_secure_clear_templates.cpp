#include "crypto_utils.h"
#include <iostream>
#include <array>
#include <cstring>

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

bool allZero(const unsigned char* p, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

} // namespace

int main() {
    bool ok = true;

    // Single trivially-copyable value through the variadic secureClear().
    {
        unsigned long value = 0xDEADBEEFUL;
        secureClear(value);
        ok &= check(value == 0, "secureClear(unsigned long) zeroes the value");
    }

    // Several values in one call (the card protocol's share-wipe path).
    {
        int a = 12345;
        long b = 67890;
        unsigned char c = 0xAB;
        secureClear(a, b, c);
        ok &= check(a == 0 && b == 0 && c == 0,
                    "secureClear(a, b, c) zeroes every argument");
    }

    // Array of trivially copyable elements: element-wise via the template
    // (each element cleared through secureClearOne).
    {
        std::array<int, 4> arr{{7, 8, 9, 10}};
        for (auto& x : arr) {
            secureClear(x);
        }
        bool zeroed = true;
        for (int x : arr) {
            zeroed &= (x == 0);
        }
        ok &= check(zeroed, "secureClear over array elements zeroes each element");
    }

    // Struct of trivially copyable members through the template.
    {
        struct Secret2 {
            int a;
            unsigned long b;
            unsigned char c[8];
        };
        Secret2 s{42, 0xCAFEBAB0UL, {1, 2, 3, 4, 5, 6, 7, 8}};
        static_assert(std::is_trivially_copyable_v<Secret2>,
                      "test struct must stay trivially copyable");
        secureClear(s);
        ok &= check(s.a == 0 && s.b == 0 && allZero(s.c, sizeof(s.c)),
                    "secureClear(struct) zeroes every member");
    }

    // mpz_class overload: limbs are wiped (value becomes 0) and the value
    // remains usable afterwards.
    {
        mpz_class secret("123456789012345678901234567890");
        secureClear(secret);
        ok &= check(secret == 0, "secureClear(mpz_class) zeroes the value");
        secret = 7;
        ok &= check(secret == 7, "mpz_class remains usable after secureClear");
    }

    // secureClearOne on a single mpz_class (the variadic helper's step).
    {
        mpz_class secret("98765432109876543210");
        secureClearOne(secret);
        ok &= check(secret == 0, "secureClearOne(mpz_class) zeroes the value");
    }

    std::cout << (ok ? "All secure-clear template tests passed"
                     : "secure-clear template tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
