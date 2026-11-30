#include "card_shuffle_protocol.h"
#include <iostream>
#include <set>
#include <exception>

using namespace CardShuffle;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    TwoPlayerCardShuffle game(256);
    try {
        game.initializePlayers("Alice", "Bob");
        ok &= check(true, "both players initialize with compatible keys");
    } catch (const std::exception& e) {
        std::cout << "  FAIL: both players initialize with compatible keys ("
                  << e.what() << ")" << std::endl;
        return 1;
    }

    game.setupDeck();
    game.player1Shuffle();
    ok &= check(game.player2VerifyAndShuffle(),
                "player 2 verifies player 1's shuffle and shuffles again");
    ok &= check(game.player1Verify(),
                "player 1 verifies player 2's final shuffle");

    std::set<int> revealed;
    bool all_revealed = true;
    for (int i = 0; i < DECK_SIZE; ++i) {
        Card card;
        if (!game.cooperativeReveal(i, card)) {
            all_revealed = false;
            continue;
        }
        if (!card.isValid()) {
            all_revealed = false;
            continue;
        }
        revealed.insert(card.toInt());
    }
    ok &= check(all_revealed, "every card is cooperatively revealed");
    ok &= check(revealed.size() == static_cast<size_t>(DECK_SIZE),
                "the revealed cards form a permutation of the deck");

    std::cout << (ok ? "All two-player protocol tests passed"
                     : "Two-player protocol tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
