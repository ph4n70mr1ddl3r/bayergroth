#include "card_shuffle_protocol.h"
#include <iostream>

using namespace CardShuffle;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    // player1Verify() immediately after player 1's own shuffle must not
    // "final-verify" player 1's round in place of player 2's: there is no
    // player-2 round yet, so it must fail.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(!proto.player1Verify(),
                    "player1Verify rejects a deck whose latest shuffle is player 1's");
    }

    // Cards cannot be revealed before the final verification, even with a
    // fully shuffled deck: both shuffles must be verified first.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle succeeds before reveal-gate check");
        Card card;
        ok &= check(!proto.cooperativeReveal(0, card),
                    "cooperativeReveal refuses before final verification");
    }

    // After a successful final verification the same reveal succeeds, and a
    // subsequent shuffle re-locks revealing until verification repeats.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle succeeds (re-lock scenario)");
        ok &= check(proto.player1Verify(), "player1Verify succeeds in-order");
        Card card;
        ok &= check(proto.cooperativeReveal(0, card),
                    "cooperativeReveal succeeds after final verification");
        // A fresh shuffle invalidates the earlier verification.
        proto.player1Shuffle();
        Card card2;
        ok &= check(!proto.cooperativeReveal(0, card2),
                    "cooperativeReveal re-locks after a new shuffle");
    }

    // Re-running setupDeck() deals a fresh deck under the same joint key; the
    // previous deck's final verification must not carry over to it.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle succeeds (re-setup scenario)");
        ok &= check(proto.player1Verify(), "player1Verify succeeds before re-setup");
        Card card;
        ok &= check(proto.cooperativeReveal(0, card),
                    "cooperativeReveal succeeds after verification");
        proto.setupDeck();
        Card card2;
        ok &= check(!proto.cooperativeReveal(0, card2),
                    "cooperativeReveal re-locks after setupDeck deals a fresh deck");
    }

    std::cout << (ok ? "All reveal/final-verification gating tests passed"
                     : "Reveal/final-verification gating tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
