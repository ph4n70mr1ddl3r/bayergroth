#include "bayer_groth_shuffle.h"
#include <iostream>
#include <random>
#include <vector>

using namespace BayerGroth;

namespace {
bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}
} // namespace

int main() {
    std::mt19937_64 rng(20261130);
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey& pk = key.pk;

    std::cout << "Testing getSecureRandom with various limits..." << std::endl;

    bool all_ok = true;

    // Test 1: limit = pk.q (the standard case)
    {
        bool ok = true;
        for (int i = 0; i < 100; ++i) {
            mpz_class val = shuffler.getSecureRandom(pk.q);
            if (val < mpz_class(0) || val >= pk.q) {
                ok = false;
                std::cout << "  FAIL: getSecureRandom(pk.q) returned " << val.get_str()
                          << " outside [0, q)" << std::endl;
                break;
            }
        }
        ok &= check(ok, "getSecureRandom(pk.q) always in [0, q)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(pk.q) range check" << std::endl;
        all_ok &= ok;
    }

    // Test 2: limit = 2
    {
        bool ok = true;
        for (int i = 0; i < 100; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(2));
            if (val < mpz_class(0) || val > mpz_class(1)) {
                ok = false;
                std::cout << "  FAIL: getSecureRandom(2) returned " << val.get_str()
                          << " outside [0, 2)" << std::endl;
                break;
            }
        }
        ok &= check(ok, "getSecureRandom(2) always in [0, 2)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(2) range check" << std::endl;
        all_ok &= ok;
    }

    // Test 3: limit = 100
    {
        bool ok = true;
        for (int i = 0; i < 100; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(100));
            if (val < mpz_class(0) || val >= mpz_class(100)) {
                ok = false;
                std::cout << "  FAIL: getSecureRandom(100) returned " << val.get_str()
                          << " outside [0, 100)" << std::endl;
                break;
            }
        }
        ok &= check(ok, "getSecureRandom(100) always in [0, 100)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(100) range check" << std::endl;
        all_ok &= ok;
    }

    // Test 4: limit = 3
    {
        bool ok = true;
        int counts[3] = {0, 0, 0};
        for (int i = 0; i < 300; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(3));
            counts[val.get_si()]++;
        }
        // Check that all three values were generated (non-zero probability)
        ok = counts[0] > 0 && counts[1] > 0 && counts[2] > 0;
        if (!ok) {
            std::cout << "  FAIL: getSecureRandom(3) only generated " 
                      << (counts[0] > 0 ? "0" : "")
                      << (counts[1] > 0 ? ", 1" : "")
                      << (counts[2] > 0 ? ", 2" : "") << " values" << std::endl;
        }
        ok &= check(ok, "getSecureRandom(3) generates all values in [0, 3)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(3) value coverage" << std::endl;
        all_ok &= ok;
    }

    // Test 5: limit = 5
    {
        bool ok = true;
        int counts[5] = {0, 0, 0, 0, 0};
        for (int i = 0; i < 500; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(5));
            counts[val.get_si()]++;
        }
        ok = counts[0] > 0 && counts[1] > 0 && counts[2] > 0 && counts[3] > 0 && counts[4] > 0;
        if (!ok) {
            std::cout << "  FAIL: getSecureRandom(5) only generated ";
            for (int j = 0; j < 5; ++j) {
                std::cout << (counts[j] > 0 ? std::to_string(j) : "");
            }
            std::cout << " values" << std::endl;
        }
        ok &= check(ok, "getSecureRandom(5) generates all values in [0, 5)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(5) value coverage" << std::endl;
        all_ok &= ok;
    }

    // Test 6: limit = 7
    {
        bool ok = true;
        int counts[7] = {0, 0, 0, 0, 0, 0, 0};
        for (int i = 0; i < 700; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(7));
            counts[val.get_si()]++;
        }
        ok = counts[0] > 0 && counts[1] > 0 && counts[2] > 0 && counts[3] > 0 && counts[4] > 0 && counts[5] > 0 && counts[6] > 0;
        if (!ok) {
            std::cout << "  FAIL: getSecureRandom(7) only generated ";
            for (int j = 0; j < 7; ++j) {
                std::cout << (counts[j] > 0 ? std::to_string(j) : "");
            }
            std::cout << " values" << std::endl;
        }
        ok &= check(ok, "getSecureRandom(7) generates all values in [0, 7)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(7) value coverage" << std::endl;
        all_ok &= ok;
    }

    std::cout << (all_ok ? "\nAll getSecureRandom tests passed." : "\nSome getSecureRandom tests FAILED.") << std::endl;
    return all_ok ? 0 : 1;
}
