#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

namespace {

PublicKey toyPk()
{
    // computeChallenge() only requires q > 1 (it is the Fiat-Shamir helper
    // the forgery tests also build on), so a fixed toy key keeps these
    // known-answer cases deterministic and instant.
    PublicKey pk;
    pk.g = mpz_class(5);
    pk.h = mpz_class(7);
    pk.q = mpz_class(1000003);
    pk.p = mpz_class(2000003);
    return pk;
}

} // namespace

int main()
{
    bool ok = true;
    BayerGrothShuffle shuffler(256);

    // The Fiat-Shamir transcript frames every size/count/permutation entry
    // as a fixed 8-byte big-endian integer so challenges are stable across
    // platforms. digestSizeT() implemented that by shifting a size_t by up
    // to 56 bits: on a platform where size_t is 32 bits, shifting by >= 32
    // is undefined behaviour, and the shift counts x86-32 actually applies
    // are masked to 5 bits, so the low word was duplicated into the high
    // four framing bytes instead of zero-extended. Every framed value on a
    // 32-bit build therefore hashed differently than on a 64-bit build --
    // cross-platform verification broke despite the fixed-width framing.
    // The expected values below pin the specification itself (8-byte
    // big-endian framing, computed independently of this codebase); they
    // are the values a correct implementation must produce on any platform,
    // including a 32-bit one where the old shifting code corrupted the
    // high framing word (e.g. permutation entry 0x01020304 must frame as
    // 00 00 00 00 01 02 03 04).

    {
        const mpz_class c = shuffler.computeChallenge(toyPk(), {}, {}, {}, ShuffleProof());
        ok &= check(c == mpz_class(614252),
                    "empty transcript challenge matches the 8-byte framing spec");
    }
    {
        // A has one row; B and D are empty and frame their own (zero) outer
        // sizes, not A's row count.
        ShuffleProof proof;
        proof.A = {{mpz_class(5)}};
        const mpz_class c = shuffler.computeChallenge(toyPk(), {}, {}, {}, proof);
        ok &= check(c == mpz_class(589457), "single-entry transcript challenge matches the spec");
    }
    {
        // A value just over the 128-byte stack buffer in hashMpzToDigest
        // (2^1031 + 7, framed as sign + 129-byte magnitude).
        ShuffleProof proof;
        mpz_class big = mpz_class(1);
        big <<= 1031;
        big += mpz_class(7);
        proof.A = {{big}};
        const mpz_class c = shuffler.computeChallenge(toyPk(), {}, {}, {}, proof);
        ok &=
            check(c == mpz_class(409293), "oversized-entry transcript challenge matches the spec");
    }
    {
        const std::vector<size_t> perm = {0x01020304ULL, 0, 42};
        const mpz_class c = shuffler.computeChallenge(toyPk(), {}, {}, perm, ShuffleProof());
        ok &= check(c == mpz_class(304105), "permutation entries frame with a zero high word");
    }
    {
        PublicKey pk = toyPk();
        pk.h = mpz_class(-7);
        ShuffleProof proof;
        proof.A = {{mpz_class(0), mpz_class(256), mpz_class(-255)}};
        proof.B = {{mpz_class(3)}};
        proof.D = {{}, {mpz_class(-1), mpz_class(0)}};
        const std::vector<Ciphertext> input = {{mpz_class(0), mpz_class(-256)},
                                               {mpz_class(7), mpz_class(2)}};
        const std::vector<Ciphertext> output = {{mpz_class(7), mpz_class(0)}};
        // D has two rows while A and B each have one: this case also pins
        // that D frames its own outer size (2), not A's row count (1).
        const std::vector<size_t> perm = {0x01020304ULL, 42};
        const mpz_class c = shuffler.computeChallenge(pk, input, output, perm, proof);
        ok &= check(c == mpz_class(156947), "mixed transcript challenge matches the spec");
    }

    // The one precondition computeChallenge() does enforce is q > 1: the
    // transcript is reduced mod q, so q <= 1 would make the challenge
    // meaningless (and a zero modulus would trap). It must throw, not
    // silently hash.
    {
        bool threw_one = false;
        bool threw_zero = false;
        bool threw_negative = false;
        PublicKey pk = toyPk();
        pk.q = mpz_class(1);
        try {
            (void) shuffler.computeChallenge(pk, {}, {}, {}, ShuffleProof());
        } catch (const std::invalid_argument &) {
            threw_one = true;
        }
        pk.q = mpz_class(0);
        try {
            (void) shuffler.computeChallenge(pk, {}, {}, {}, ShuffleProof());
        } catch (const std::invalid_argument &) {
            threw_zero = true;
        }
        pk.q = mpz_class(-5);
        try {
            (void) shuffler.computeChallenge(pk, {}, {}, {}, ShuffleProof());
        } catch (const std::invalid_argument &) {
            threw_negative = true;
        }
        ok &= check(threw_one, "computeChallenge with q == 1 throws std::invalid_argument");
        ok &= check(threw_zero, "computeChallenge with q == 0 throws std::invalid_argument");
        ok &=
            check(threw_negative, "computeChallenge with negative q throws std::invalid_argument");
    }

    std::cout << (ok ? "All challenge framing-width tests passed"
                     : "Challenge framing-width tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
