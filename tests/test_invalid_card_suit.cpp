#include "card_shuffle_protocol.h"
#include <iostream>
#include <limits>
#include <string>

using namespace CardShuffle;

namespace {

bool check(bool condition, const char* message) {
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    // Card is a plain struct with public fields, so a caller can store a
    // suit outside [0, 4) (e.g. static_cast<Suit>(99) while decoding an
    // untrusted byte). isValid()/toString()/toInt() are meant to reject such
    // cards. The previous isValid() compared the enum directly
    // (suit >= 0 && suit < 4): merely loading an out-of-range enum value is
    // undefined behaviour, which UBSan reports as "load of value ... not a
    // valid value for type 'Suit'" in isValid() itself -- the guard tripped
    // the sanitizer it was supposed to satisfy (visible in the ASan/UBSan
    // build with UBSAN_OPTIONS=halt_on_error=1). isValid() must inspect the
    // suit's integer representation instead of loading the enum.
    for (int bad_suit : {-2, -1, 4, 5, 99}) {
        Card card;
        card.rank = 0;
        card.suit = static_cast<Suit>(bad_suit);
        const std::string label = "suit " + std::to_string(bad_suit);
        ok &= check(!card.isValid(), (label + " is invalid").c_str());
        ok &= check(card.toInt() == -1, (label + " toInt() returns -1").c_str());
        ok &= check(card.toString() == "Unknown",
                    (label + " toString() returns the placeholder").c_str());
    }

    // An invalid suit must be rejected even when the rank is also invalid,
    // and for extreme stored values.
    {
        Card card;
        card.rank = -1;
        card.suit = static_cast<Suit>(std::numeric_limits<int>::max());
        ok &= check(!card.isValid(), "suit INT_MAX with rank -1 is invalid");
        ok &= check(card.toInt() == -1, "suit INT_MAX toInt() returns -1");
        ok &= check(card.toString() == "Unknown",
                    "suit INT_MAX toString() returns the placeholder");
    }

    // The four real suits stay valid and round-trip.
    for (int s = 0; s < 4; ++s) {
        Card card;
        card.rank = 12;
        card.suit = static_cast<Suit>(s);
        ok &= check(card.isValid(), "in-range suit is valid");
        ok &= check(card.toInt() == s * 13 + 12, "in-range suit toInt() is correct");
    }

    std::cout << (ok ? "All invalid-card-suit tests passed"
                     : "Invalid-card-suit tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
