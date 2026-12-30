#include "bayer_groth_shuffle.h"
#include "card_shuffle_protocol.h"
#include "crypto_utils.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <type_traits>

using namespace BayerGroth;

// The public headers make several noexcept promises that behavior depends
// on: verify() is noexcept (it must fail closed, never terminate, on OOM),
// the noexcept mod* helpers (modExp/modAdd/modSub/modMul) return 0 for
// degenerate moduli instead of throwing, constantTimeEquals is noexcept,
// the free size estimators are noexcept, KeyPair's move operations are
// noexcept, and Card's toInt()/isValid() plus the secure-clear helpers are
// noexcept.
// A signature edit that drops one of these specifiers would silently
// change that behavior; pin each one here so the change is a deliberate,
// visible decision.
//
// The checks use lvalue arguments on purpose: noexcept applied to an
// expression mentioning mpz_class temporaries (mpz_class(1), ...) is false
// even for a noexcept function, because the temporaries' constructors can
// throw bad_alloc. With pre-built lvalues the only remaining operation is
// the call itself, so noexcept(call) asks exactly about the declaration.
int main()
{
    bool ok = true;

    ok &= check(std::is_nothrow_move_constructible_v<KeyPair>,
                "KeyPair move constructor is noexcept");
    ok &= check(std::is_nothrow_move_assignable_v<KeyPair>, "KeyPair move assignment is noexcept");
    ok &= check(std::is_nothrow_destructible_v<KeyPair>, "KeyPair destructor is noexcept");
    ok &= check(!std::is_copy_constructible_v<KeyPair> && !std::is_copy_assignable_v<KeyPair>,
                "KeyPair is move-only (copy operations are deleted)");

    ok &= check(!std::is_copy_constructible_v<CardShuffle::TwoPlayerCardShuffle> &&
                    !std::is_copy_assignable_v<CardShuffle::TwoPlayerCardShuffle> &&
                    !std::is_move_constructible_v<CardShuffle::TwoPlayerCardShuffle> &&
                    !std::is_move_assignable_v<CardShuffle::TwoPlayerCardShuffle>,
                "TwoPlayerCardShuffle is neither copyable nor movable");

    const mpz_class one(1);
    const mpz_class two(2);
    const mpz_class seven(7);
    ok &= check(noexcept(BayerGrothShuffle::modExp(two, seven, seven)), "modExp is noexcept");
    ok &= check(noexcept(BayerGrothShuffle::modAdd(one, two, seven)), "modAdd is noexcept");
    ok &= check(noexcept(BayerGrothShuffle::modSub(one, two, seven)), "modSub is noexcept");
    ok &= check(noexcept(BayerGrothShuffle::modMul(one, two, seven)), "modMul is noexcept");

    ok &= check(noexcept(BayerGrothShuffle::constantTimeEquals(one, two)),
                "constantTimeEquals(mpz, mpz) is noexcept");
    const unsigned char byte_a = 0xAB;
    const unsigned char byte_b = 0xCD;
    ok &= check(noexcept(BayerGrothShuffle::constantTimeEquals(&byte_a, 1, &byte_b, 1)),
                "constantTimeEquals(bytes) is noexcept");

    {
        BayerGrothShuffle shuffler(256);
        const PublicKey pk{};
        const std::vector<Ciphertext> empty_cts;
        const std::vector<size_t> empty_perm;
        const ShuffleProof proof{};
        ok &= check(noexcept(shuffler.verify(pk, empty_cts, empty_cts, empty_perm, proof)),
                    "verify() is noexcept");
    }

    const ShuffleProof proof{};
    const Ciphertext ct{};
    ok &= check(noexcept(estimateProofSize(proof)), "estimateProofSize is noexcept");
    ok &= check(noexcept(estimateCiphertextSize(ct)), "estimateCiphertextSize is noexcept");

    const CardShuffle::Card card{};
    ok &= check(noexcept(card.toInt()), "Card::toInt is noexcept");
    ok &= check(noexcept(card.isValid()), "Card::isValid is noexcept");
    ok &= check(!noexcept(card.toString()),
                "Card::toString is not noexcept (string allocation can fail)");

    // secureClearBytes is deliberately NOT noexcept: a null buffer with a
    // non-zero size throws std::invalid_argument so the misuse is reported
    // instead of silently leaving secret bytes in place (see crypto_utils.h).
    unsigned char buf[4] = {1, 2, 3, 4};
    const size_t buf_len = sizeof(buf);
    ok &= check(!noexcept(secureClearBytes(buf, buf_len)),
                "secureClearBytes is not noexcept (throws on null + nonzero size)");
    mpz_class secret(12345);
    ok &= check(noexcept(secureClearMpz(secret)), "secureClearMpz is noexcept");
    ok &= check(noexcept(secureClear(secret)), "secureClear(mpz_class) is noexcept");

    std::cout << (ok ? "All noexcept contract tests passed" : "Noexcept contract tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
