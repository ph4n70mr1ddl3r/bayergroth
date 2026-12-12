#include "crypto_utils.h"

#include <gmp.h>
#include <iostream>

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

// True iff every limb in limbs[0, count) is zero: no residue of the old
// value may survive in the allocation.
bool allZero(const mp_limb_t* limbs, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (limbs[i] != 0) {
            return false;
        }
    }
    return true;
}

} // namespace

int main() {
    bool ok = true;

    // 256-bit secret with a distinct non-zero pattern in every limb (4 limbs
    // on a 64-bit limb platform, 8 on a 32-bit one).
    const char* const secret_hex =
        "0x4444444444444444333333333333333322222222222222221111111111111111";

    // secureClearMpz must wipe the whole limb allocation, not just the
    // limbs in use at the current value. Shrinking a value (assigning a
    // smaller number, or 0) only reduces mpz_size: GMP keeps the allocated
    // limb array, and the old secret limbs above the new size stay in
    // memory. The old implementation cleansed only mpz_size() limbs, so
    // after a shrink every higher limb still held the previous secret --
    // e.g. a KeyPair secret that was overwritten with a smaller value (or
    // cleared after a move left it at 0) would survive in the heap buffer
    // its mpz_class still owns, despite secureClearMpz reporting it gone.
    {
        mpz_class v(secret_hex);
        const mp_limb_t* limbs = mpz_limbs_read(v.get_mpz_t());
        const size_t full_limbs = mpz_size(v.get_mpz_t());
        ok &= check(full_limbs >= 2 && !allZero(limbs, full_limbs),
                    "setup: secret spans multiple non-zero limbs");

        // In-place shrink (mpz_set_ui, as secureClearMpz itself and
        // moved-from clearing use -- not gmpxx assignment from a temporary,
        // which may swap allocations instead).
        mpz_set_ui(v.get_mpz_t(), 5);
        ok &= check(mpz_size(v.get_mpz_t()) == 1 &&
                        mpz_limbs_read(v.get_mpz_t()) == limbs &&
                        !allZero(limbs, full_limbs),
                    "setup: shrinking to 5 keeps the allocation and its old limbs");

        secureClearMpz(v);
        ok &= check(v == mpz_class(0), "shrunk-to-5 value is zero after secureClearMpz");
        ok &= check(allZero(limbs, full_limbs),
                    "secureClearMpz wipes limbs above the shrunk size too");
    }
    {
        mpz_class v(secret_hex);
        const mp_limb_t* limbs = mpz_limbs_read(v.get_mpz_t());
        const size_t full_limbs = mpz_size(v.get_mpz_t());

        mpz_set_ui(v.get_mpz_t(), 0);
        ok &= check(mpz_size(v.get_mpz_t()) == 0 &&
                        mpz_limbs_read(v.get_mpz_t()) == limbs &&
                        !allZero(limbs, full_limbs),
                    "setup: shrinking to 0 keeps the allocation and its old limbs");

        secureClearMpz(v);
        ok &= check(v == mpz_class(0), "shrunk-to-0 value is zero after secureClearMpz");
        ok &= check(allZero(limbs, full_limbs),
                    "secureClearMpz wipes every limb of a value shrunk to 0");
    }

    // Regression: a full-size (here negative) value is still wiped over all
    // of its limbs, and a default zero value with no allocation is a no-op.
    {
        mpz_class v(secret_hex);
        v = -v;
        const mp_limb_t* limbs = mpz_limbs_read(v.get_mpz_t());
        const size_t full_limbs = mpz_size(v.get_mpz_t());
        secureClearMpz(v);
        ok &= check(v == mpz_class(0) && allZero(limbs, full_limbs),
                    "full-size negative value is wiped over all limbs");
    }
    {
        mpz_class v;
        secureClearMpz(v);
        ok &= check(v == mpz_class(0),
                    "secureClearMpz on a default zero value is a no-op");
    }

    std::cout << (ok ? "All secureClearMpz shrunk-limb tests passed"
                     : "secureClearMpz shrunk-limb tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
