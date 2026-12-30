#include "bayer_groth_shuffle.h"
#include "crypto_utils.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

void thrower()
{
    throw std::runtime_error("forced throw for guard test");
}

} // namespace

int main()
{
    bool ok = true;

    // ScopedSecureClear: value cleared at scope exit and on the throw path.
    {
        mpz_class secret(987654321);
        {
            const ScopedSecureClear guard(secret);
            (void) guard;
        }
        ok &= check(secret == 0, "ScopedSecureClear clears the guarded mpz at scope exit");
    }
    {
        mpz_class secret(424242);
        bool caught = false;
        try {
            const ScopedSecureClear guard(secret);
            (void) guard;
            thrower();
        } catch (const std::runtime_error &) {
            caught = true;
        }
        ok &= check(caught && secret == 0,
                    "ScopedSecureClear clears the guarded mpz on a throw path");
    }

    // ScopedSecureClearBytes: buffer bytes zeroed at scope exit.
    {
        std::vector<unsigned char> bytes(16, 0xAB);
        {
            const ScopedSecureClearBytes guard(bytes);
            (void) guard;
        }
        bool all_zero = true;
        for (unsigned char byte : bytes) {
            all_zero &= (byte == 0);
        }
        ok &= check(all_zero, "ScopedSecureClearBytes zeroes the guarded buffer");
    }

    // ScopedSecureClearVector: every element cleared.
    {
        std::vector<mpz_class> values = {mpz_class(11), mpz_class(22), mpz_class(33)};
        {
            const ScopedSecureClearVector guard(values);
            (void) guard;
        }
        ok &= check(values[0] == 0 && values[1] == 0 && values[2] == 0,
                    "ScopedSecureClearVector clears every element");
    }

    // ScopedSecureClearMatrix: every entry of every row cleared.
    {
        std::vector<std::vector<mpz_class>> matrix = {{mpz_class(1), mpz_class(2)},
                                                      {mpz_class(3), mpz_class(4)}};
        {
            const ScopedSecureClearMatrix guard(matrix);
            (void) guard;
        }
        bool all_zero = true;
        for (const auto &row : matrix) {
            for (const auto &value : row) {
                all_zero &= (value == 0);
            }
        }
        ok &= check(all_zero, "ScopedSecureClearMatrix clears every entry");
    }

    // Guards on empty containers are no-ops (no crash, no throw).
    {
        std::vector<mpz_class> empty_values;
        std::vector<std::vector<mpz_class>> empty_matrix;
        std::vector<unsigned char> empty_bytes;
        std::vector<size_t> empty_permutation;
        {
            const ScopedSecureClearVector guard_values(empty_values);
            const ScopedSecureClearMatrix guard_matrix(empty_matrix);
            const ScopedSecureClearBytes guard_bytes(empty_bytes);
            const ScopedSecureClearPermutation guard_permutation(empty_permutation);
            (void) guard_values;
            (void) guard_matrix;
            (void) guard_bytes;
            (void) guard_permutation;
        }
        ok &= check(true, "guards on empty containers are safe no-ops");
    }

    // ScopedSecureClearPermutation: the guarded permutation is cleared on exit.
    {
        std::vector<size_t> permutation = {1, 2, 3, 4};
        {
            const ScopedSecureClearPermutation guard(permutation);
            (void) guard;
        }
        ok &= check(permutation.empty(),
                    "ScopedSecureClearPermutation wipes and clears the permutation");
    }

    // ScopedSecureClearPermutation must also wipe on a throw path.
    {
        std::vector<size_t> permutation = {4, 3, 2, 1};
        bool caught = false;
        try {
            const ScopedSecureClearPermutation guard(permutation);
            (void) guard;
            thrower();
        } catch (const std::runtime_error &) {
            caught = true;
        }
        ok &= check(caught && permutation.empty(),
                    "ScopedSecureClearPermutation wipes and clears on a throw path");
    }

    std::cout << (ok ? "All secure-clear guard tests passed" : "Secure-clear guard tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
