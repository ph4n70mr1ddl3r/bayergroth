#include "card_shuffle_protocol.h"
#include <iostream>
#include <set>

using namespace CardShuffle;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main()
{
    bool ok = true;

    // setupDeck() builds the new deck locally and commits it (with a cleared
    // shuffle history and a re-locked reveal) only once every card is
    // encrypted. The externally visible half of that contract: a fresh
    // setupDeck after a fully verified round must discard the old history,
    // re-lock reveal, and require the full shuffle/verify sequence again
    // before anything can be revealed from the new deck.
    {
        TwoPlayerCardShuffle proto(256);
        proto.initializePlayers("Alice", "Bob");
        proto.setupDeck();
        proto.player1Shuffle();
        ok &=
            check(proto.player2VerifyAndShuffle(), "first deck: player2VerifyAndShuffle succeeds");
        ok &= check(proto.player1Verify(), "first deck: player1Verify succeeds");
        Card card;
        ok &= check(proto.cooperativeReveal(0, card),
                    "first deck: reveal unlocked after final verification");

        proto.setupDeck();
        ok &=
            check(!proto.cooperativeReveal(0, card), "second deck: reveal re-locked by setupDeck");
        ok &= check(!proto.player1Verify(), "second deck: no stale player-2 round left to verify");

        proto.player1Shuffle();
        ok &= check(!proto.cooperativeReveal(0, card),
                    "second deck: reveal still locked after player 1 shuffle");
        ok &=
            check(proto.player2VerifyAndShuffle(), "second deck: player2VerifyAndShuffle succeeds");
        ok &= check(proto.player1Verify(), "second deck: player1Verify succeeds");

        std::set<int> seen;
        bool all_revealed = true;
        for (int i = 0; i < DECK_SIZE; ++i) {
            Card revealed;
            if (!proto.cooperativeReveal(i, revealed)) {
                all_revealed = false;
                break;
            }
            seen.insert(revealed.toInt());
        }
        ok &= check(all_revealed, "second deck: every position reveals");
        ok &= check(seen.size() == static_cast<size_t>(DECK_SIZE),
                    "second deck: revealed cards form a full distinct deck");
    }

    std::cout << (ok ? "All setup-deck replacement tests passed"
                     : "Setup-deck replacement tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
