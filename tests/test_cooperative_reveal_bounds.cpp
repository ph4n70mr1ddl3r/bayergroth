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

    // cooperativeReveal must not perform out-of-bounds access when the deck
    // has not been set up (encryptedCards is empty). It should fail gracefully.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        // Intentionally do NOT call setupDeck().
        Card card;
        bool revealed = proto.cooperativeReveal(0, card);
        ok &= check(!revealed,
                    "cooperativeReveal rejects reveal when deck is not initialized");
    }

    // Out-of-range positions must also be rejected. Reveal requires a final
    // verification first (see test_reveal_requires_final_verification), so
    // run the full shuffle/verify sequence before probing positions.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "setup: player2VerifyAndShuffle succeeds before bounds probes");
        ok &= check(proto.player1Verify(), "setup: player1Verify succeeds before bounds probes");
        Card card;
        ok &= check(!proto.cooperativeReveal(-1, card),
                    "cooperativeReveal rejects negative position");
        ok &= check(!proto.cooperativeReveal(DECK_SIZE, card),
                    "cooperativeReveal rejects position == DECK_SIZE");
    }

    // Sanity: a valid reveal still works after setup and final verification.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &= check(proto.player2VerifyAndShuffle(),
                    "setup: player2VerifyAndShuffle succeeds before sanity reveal");
        ok &= check(proto.player1Verify(), "setup: player1Verify succeeds before sanity reveal");
        Card card;
        bool revealed = proto.cooperativeReveal(0, card);
        ok &= check(revealed, "cooperativeReveal succeeds for a valid initialized deck position");
        if (revealed) {
            ok &= check(card.isValid(), "revealed card is valid");
        }
    }

    std::cout << (ok ? "All cooperative reveal bounds tests passed"
                     : "Cooperative reveal bounds tests FAILED") << std::endl;
    return ok ? 0 : 1;
}
