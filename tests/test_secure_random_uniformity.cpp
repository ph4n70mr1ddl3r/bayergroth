#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <vector>

using namespace BayerGroth;

int main()
{
    BayerGrothShuffle shuffler(256);

    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;

    std::cout << "Testing getSecureRandom uniformity via rejection sampling..." << std::endl;

    bool all_ok = true;

    // Test with small limits to verify rejection sampling works correctly
    // The key property: max_valid + 1 must be a multiple of limit
    // So that result_mpz % limit is uniformly distributed

    // Test 1: limit = 3 (small limit to exercise rejection sampling)
    {
        bool ok = true;
        int counts[3] = {0, 0, 0};
        for (int i = 0; i < 3000; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(3));
            counts[val.get_si()]++;
        }
        // With proper rejection sampling, all three values should appear
        // and approximately equally often (bias is at most 1 count)
        ok &= check(counts[0] > 0, "value 0 generated");
        ok &= check(counts[1] > 0, "value 1 generated");
        ok &= check(counts[2] > 0, "value 2 generated");
        if (!ok) {
            std::cout << "  counts: 0=" << counts[0] << ", 1=" << counts[1] << ", 2=" << counts[2]
                      << std::endl;
        }
        // Check rough uniformity: each value should have roughly 1000 counts out of 3000.
        // The [800, 1200] window is +/-7.7 sigma (sd ~= 25.8) -- wide enough
        // that a correct sampler essentially never trips it, narrow enough
        // that a biased one (e.g. no rejection) does. Do not tighten without
        // recomputing sigma.
        ok &= check(counts[0] >= 800 && counts[0] <= 1200, "value 0 count in reasonable range");
        ok &= check(counts[1] >= 800 && counts[1] <= 1200, "value 1 count in reasonable range");
        ok &= check(counts[2] >= 800 && counts[2] <= 1200, "value 2 count in reasonable range");
        ok &= check(shuffler.getSecureRandom(mpz_class(3)) >= mpz_class(0) &&
                        shuffler.getSecureRandom(mpz_class(3)) < mpz_class(3),
                    "getSecureRandom(3) always in [0, 3)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(3) uniformity and range"
                  << std::endl;
        all_ok &= ok;
    }

    // Test 2: limit = 2
    {
        bool ok = true;
        int counts[2] = {0, 0};
        for (int i = 0; i < 3000; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(2));
            counts[val.get_si()]++;
        }
        ok &= check(counts[0] > 0 && counts[1] > 0, "both values 0 and 1 generated");
        // With 3000 samples and p=0.5, expect ~1500 counts per value
        ok &= check(counts[0] >= 1300 && counts[0] <= 1700, "value 0 count in reasonable range");
        ok &= check(counts[1] >= 1300 && counts[1] <= 1700, "value 1 count in reasonable range");
        ok &= check(shuffler.getSecureRandom(mpz_class(2)) >= mpz_class(0) &&
                        shuffler.getSecureRandom(mpz_class(2)) <= mpz_class(1),
                    "getSecureRandom(2) always in [0, 2)");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(2) uniformity and range"
                  << std::endl;
        all_ok &= ok;
    }

    // Test 3: limit = 100
    {
        bool ok = true;
        int counts[100] = {0};
        for (int i = 0; i < 5000; ++i) {
            mpz_class val = shuffler.getSecureRandom(mpz_class(100));
            counts[val.get_si()]++;
        }
        ok &= check(shuffler.getSecureRandom(mpz_class(100)) >= mpz_class(0) &&
                        shuffler.getSecureRandom(mpz_class(100)) < mpz_class(100),
                    "getSecureRandom(100) always in [0, 100)");
        // Check that not all values are the same (would indicate bug)
        bool all_same = true;
        for (int i = 1; i < 100; ++i) {
            if (counts[i] != counts[0]) {
                all_same = false;
                break;
            }
        }
        ok &= check(!all_same, "getSecureRandom(100) generates multiple different values");
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(100) range and variety"
                  << std::endl;
        all_ok &= ok;
    }

    // Test 4: limit = pk.q (the standard case with the actual key's q)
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
        std::cout << (ok ? "  PASS" : "  FAIL") << ": getSecureRandom(pk.q) range check"
                  << std::endl;
        all_ok &= ok;
    }

    std::cout << (all_ok ? "\nAll getSecureRandom uniformity tests passed."
                         : "\nSome getSecureRandom uniformity tests FAILED.")
              << std::endl;
    return all_ok ? 0 : 1;
}