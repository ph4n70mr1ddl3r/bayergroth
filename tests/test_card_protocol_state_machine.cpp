#include "card_shuffle_protocol.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>

using namespace CardShuffle;

int main()
{
    bool ok = true;

    // Before initializePlayers() the players hold default (all-zero) keys:
    // every protocol step must refuse rather than encrypt under a joint
    // key built from zeros.
    {
        TwoPlayerCardShuffle proto(256);
        bool setupThrew = false;
        try {
            proto.setupDeck();
        } catch (const std::runtime_error &) {
            setupThrew = true;
        }
        ok &= check(setupThrew, "setupDeck before initializePlayers throws");

        bool shuffleThrew = false;
        try {
            proto.player1Shuffle();
        } catch (const std::runtime_error &) {
            shuffleThrew = true;
        }
        ok &= check(shuffleThrew, "player1Shuffle before initializePlayers throws");
        ok &= check(!proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle before initializePlayers fails");
        ok &= check(!proto.player1Verify(), "player1Verify before initializePlayers fails");

        Card card;
        ok &= check(!proto.cooperativeReveal(0, card),
                    "cooperativeReveal before initializePlayers fails");
        ok &= check(!proto.revealAllCards(), "revealAllCards before verification reports failure");
    }

    // player1Shuffle before setupDeck must throw (no deck to shuffle).
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        bool threw = false;
        try {
            proto.player1Shuffle();
        } catch (const std::runtime_error &) {
            threw = true;
        }
        ok &= check(threw, "player1Shuffle before setupDeck throws");
    }

    // player2VerifyAndShuffle with no prior shuffle must fail cleanly.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        ok &= check(!proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle before player1 shuffle fails");
    }

    // A second player1Shuffle without player 2 acting in between must throw.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        bool threw = false;
        try {
            proto.player1Shuffle();
        } catch (const std::runtime_error &) {
            threw = true;
        }
        ok &= check(threw, "double player1Shuffle throws (out of order)");
    }

    // After player 2 shuffles, player 1 must verify that round before
    // starting another shuffle: skipping verification would let player 2's
    // unverified (possibly substituted) deck become the base of the next
    // proven shuffle chain. Once player1Verify succeeds, a new shuffle is
    // allowed again.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "skip-verify scenario: player2VerifyAndShuffle succeeds");
        bool threw = false;
        try {
            proto.player1Shuffle();
        } catch (const std::runtime_error &) {
            threw = true;
        }
        ok &= check(threw, "player1Shuffle before verifying player 2's round throws");
        ok &= check(proto.player1Verify(), "skip-verify scenario: player1Verify succeeds");
        bool allowed = true;
        try {
            proto.player1Shuffle();
        } catch (...) {
            allowed = false;
        }
        ok &= check(allowed, "player1Shuffle is allowed after player1Verify succeeds");
        // The chained round must complete end to end and unlock reveal again.
        ok &= check(proto.player2VerifyAndShuffle(),
                    "second cycle: player2VerifyAndShuffle succeeds after a new shuffle");
        ok &= check(proto.player1Verify(),
                    "second cycle: player1Verify succeeds after a new player-2 shuffle");
        Card card;
        ok &= check(proto.cooperativeReveal(0, card) && card.isValid(),
                    "second cycle: reveal succeeds after both new rounds verify");
    }

    // The full in-order sequence still works end to end, and player1Verify
    // is re-callable (pure check, no state change).
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(), "in-order player2VerifyAndShuffle succeeds");
        ok &= check(proto.player1Verify(), "player1Verify succeeds");
        ok &= check(proto.player1Verify(), "player1Verify is re-callable");
        ok &= check(!proto.player2VerifyAndShuffle(),
                    "player2VerifyAndShuffle out of order after player1Verify returns false");
        ok &= check(proto.revealAllCards(), "revealAllCards reports success for a complete deck");
    }

    // Re-initializing the players replaces both key pairs; a deck encrypted
    // under the previous joint key would be undecryptable, so the deck and
    // its verification lock must be dropped rather than left behind.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "re-init scenario: player2VerifyAndShuffle succeeds");
        ok &= check(proto.player1Verify(), "re-init scenario: player1Verify succeeds");
        Card card;
        ok &= check(proto.cooperativeReveal(0, card),
                    "re-init scenario: reveal works before re-initialization");

        proto.initializePlayers("Alice2", "Bob2");
        ok &= check(!proto.cooperativeReveal(0, card),
                    "cooperativeReveal locked after re-initialization drops the verified deck");
        bool threw = false;
        try {
            proto.player1Shuffle();
        } catch (const std::runtime_error &) {
            threw = true;
        }
        ok &= check(threw, "player1Shuffle after re-initialization throws (no deck)");
        ok &= check(!proto.player1Verify(),
                    "player1Verify after re-initialization finds no player 2 round");
    }

    std::cout << (ok ? "All card protocol state machine tests passed"
                     : "Card protocol state machine tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
