#include "card_shuffle_protocol.h"
#include <iostream>
#include <string>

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

    // Every valid card must stringify without touching memory outside the
    // rank/suit tables, and fromInt/toInt must stay inverse on the full deck.
    // The string content itself is asserted against an independently built
    // expectation (rank label + suit glyph by value), so a swapped table
    // entry or wrong glyph cannot pass silently.
    {
        static const char *const expected_ranks[] = {"A", "2", "3",  "4", "5", "6", "7",
                                                     "8", "9", "10", "J", "Q", "K"};
        static const char *const expected_suits[] = {"♥", "♦", "♣", "♠"};
        bool all_valid = true;
        for (int v = 0; v < DECK_SIZE; ++v) {
            const Card card = Card::fromInt(v);
            if (!card.isValid() || card.toInt() != v) {
                all_valid = false;
            }
            const std::string expected =
                std::string(expected_ranks[v % 13]) + expected_suits[v / 13];
            if (card.toString() != expected) {
                all_valid = false;
                std::cout << "  FAIL detail: value " << v << " stringified as " << card.toString()
                          << ", expected " << expected << std::endl;
            }
        }
        ok &=
            check(all_valid, "every card in [0, DECK_SIZE) round-trips and stringifies correctly");
    }

    // A Card is a plain struct with public fields, so callers can hand
    // toString() a rank outside [0, 13). The old implementation indexed
    // ranks[rank] unconditionally, reading past the end of the table
    // (ASan: global-buffer-overflow) for rank >= 13 and before it for rank < 0.
    // It must return a safe placeholder instead.
    {
        Card bad_high;
        bad_high.rank = 13;
        bad_high.suit = HEARTS;
        ok &= check(!bad_high.isValid(), "setup: rank 13 card is invalid");
        ok &=
            check(bad_high.toString() == "Unknown", "toString of rank 13 returns the placeholder");

        Card bad_low;
        bad_low.rank = -1;
        bad_low.suit = HEARTS;
        ok &= check(!bad_low.isValid(), "setup: rank -1 card is invalid");
        ok &= check(bad_low.toString() == "Unknown", "toString of rank -1 returns the placeholder");
    }

    // fromInt must reject values outside [0, DECK_SIZE) instead of
    // producing a card whose suit/rank fall outside the tables.
    {
        bool threw_high = false;
        try {
            (void) Card::fromInt(DECK_SIZE);
        } catch (const std::invalid_argument &) {
            threw_high = true;
        }
        ok &= check(threw_high, "fromInt(DECK_SIZE) throws std::invalid_argument");

        bool threw_low = false;
        try {
            (void) Card::fromInt(-1);
        } catch (const std::invalid_argument &) {
            threw_low = true;
        }
        ok &= check(threw_low, "fromInt(-1) throws std::invalid_argument");

        ok &= check(Card::fromInt(DECK_SIZE - 1).isValid(),
                    "fromInt(DECK_SIZE - 1) is valid (upper boundary)");
    }

    // A default-constructed Card must have defined members rather than
    // indeterminate stack garbage, so it is safe to stringify immediately.
    {
        Card card;
        ok &= check(card.isValid(), "default-constructed card has defined, valid members");
        ok &= check(card.toString() == "A♥", "default-constructed card stringifies as A♥");
    }

    std::cout << (ok ? "All invalid-card toString tests passed"
                     : "Invalid-card toString tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
