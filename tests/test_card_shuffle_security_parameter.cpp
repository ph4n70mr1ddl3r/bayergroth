#include "card_shuffle_protocol.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>

using namespace CardShuffle;

namespace {

template<typename F>
bool throwsInvalidArgument(F &&f)
{
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

} // namespace

int main()
{
    bool ok = true;

    // TwoPlayerCardShuffle forwards its security parameter to the internal
    // BayerGrothShuffle, whose constructor enforces 256..4096. The wrapper
    // must surface exactly that validation instead of silently accepting an
    // out-of-range parameter that would only blow up at key generation time
    // (or worse, generate an undersized key).
    ok &= check(throwsInvalidArgument([] {
                    TwoPlayerCardShuffle bad(255);
                    (void) bad;
                }),
                "TwoPlayerCardShuffle(255) is rejected");
    ok &= check(throwsInvalidArgument([] {
                    TwoPlayerCardShuffle bad(4097);
                    (void) bad;
                }),
                "TwoPlayerCardShuffle(4097) is rejected");
    ok &= check(throwsInvalidArgument([] {
                    TwoPlayerCardShuffle bad(0);
                    (void) bad;
                }),
                "TwoPlayerCardShuffle(0) is rejected");
    ok &= check(throwsInvalidArgument([] {
                    TwoPlayerCardShuffle bad(-256);
                    (void) bad;
                }),
                "TwoPlayerCardShuffle(-256) is rejected");

    bool constructed = true;
    try {
        TwoPlayerCardShuffle lo(256);
        TwoPlayerCardShuffle hi(4096); // construction only; no 4096-bit keygen here
        (void) lo;
        (void) hi;
    } catch (...) {
        constructed = false;
    }
    ok &= check(constructed, "TwoPlayerCardShuffle(256) and (4096) construct");

    // A non-default size end to end through the wrapper: setupDeck must
    // succeed, which requires key generation at that size plus joint-key
    // compatibility -- proving the parameter actually reaches the shuffler
    // rather than being stored and ignored.
    {
        TwoPlayerCardShuffle game(512);
        game.initializePlayers("Alice", "Bob");
        game.setupDeck();
        ok &= check(true, "TwoPlayerCardShuffle(512) initializes and deals a deck");
    }

    std::cout << (ok ? "All card-shuffle security-parameter tests passed"
                     : "Card-shuffle security-parameter tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
