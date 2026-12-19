#include "crypto_utils.h"
#include "test_support.h"
#include <iostream>
#include <vector>

// Guards must wipe reserved-but-unused capacity even when the container was
// cleared (size == 0) before destruction: the bytes are still in heap memory
// until the vector's destructor frees them.

int main()
{
    bool ok = true;

    // ScopedSecureClearBytes wipes reserved capacity after clear().
    {
        std::vector<unsigned char> bytes;
        bytes.assign(64, 0xAB);
        bytes.clear();
        const bool has_capacity = bytes.capacity() > 0;
        ok &= check(has_capacity, "cleared byte vector retains capacity");
        {
            const ScopedSecureClearBytes guard(bytes);
            (void) guard;
        }
        bool all_zero = true;
        unsigned char *p = bytes.data();
        for (size_t i = 0; i < bytes.capacity(); ++i) {
            if (p[i] != 0) {
                all_zero = false;
            }
        }
        ok &= check(all_zero, "ScopedSecureClearBytes wipes reserved capacity after clear()");
    }

    // ScopedSecureClearBytes wipes reserved capacity on a never-filled vector
    // that reserved memory.
    {
        std::vector<unsigned char> bytes;
        bytes.reserve(16);
        {
            const ScopedSecureClearBytes guard(bytes);
            (void) guard;
        }
        bool all_zero = true;
        unsigned char *p = bytes.data();
        for (size_t i = 0; i < bytes.capacity(); ++i) {
            if (p[i] != 0) {
                all_zero = false;
            }
        }
        ok &= check(all_zero, "ScopedSecureClearBytes wipes reserved capacity on empty vector");
    }

    // ScopedSecureClearPermutation wipes reserved capacity after clear().
    {
        std::vector<size_t> permutation;
        permutation.assign(8, 0xDEADBEEF);
        permutation.clear();
        const bool has_capacity = permutation.capacity() > 0;
        ok &= check(has_capacity, "cleared permutation vector retains capacity");
        {
            const ScopedSecureClearPermutation guard(permutation);
            (void) guard;
        }
        bool all_zero = true;
        size_t *p = permutation.data();
        for (size_t i = 0; i < permutation.capacity(); ++i) {
            if (p[i] != 0) {
                all_zero = false;
            }
        }
        ok &= check(all_zero,
                    "ScopedSecureClearPermutation wipes reserved capacity after clear()");
    }

    // Non-empty containers still wipe everything (capacity covers elements).
    {
        std::vector<unsigned char> bytes(8, 0xCD);
        {
            const ScopedSecureClearBytes guard(bytes);
            (void) guard;
        }
        bool all_zero = true;
        unsigned char *p = bytes.data();
        for (size_t i = 0; i < bytes.capacity(); ++i) {
            if (p[i] != 0) {
                all_zero = false;
            }
        }
        ok &= check(all_zero, "ScopedSecureClearBytes wipes capacity for non-empty vector");
    }

    std::cout << (ok ? "All secure-clear capacity-residue tests passed"
                     : "Secure-clear capacity-residue tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
