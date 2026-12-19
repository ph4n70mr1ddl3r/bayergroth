#include "card_shuffle_protocol.h"

#include <chrono>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <set>

// Demo driver for the two-player card shuffle. All protocol logic lives in
// CardShuffle::TwoPlayerCardShuffle (src/card_shuffle_protocol.{h,cpp}); this
// file only drives it and reports timings.

int main()
{
    std::cout << "========================================" << std::endl;
    std::cout << "  Two-Player Card Shuffle Protocol" << std::endl;
    std::cout << "  Based on Bayer-Groth 2012 Shuffle" << std::endl;
    std::cout << "========================================" << std::endl;

    const auto totalStart = std::chrono::high_resolution_clock::now();

    try {
        CardShuffle::TwoPlayerCardShuffle game(256);

        game.initializePlayers("Alice", "Bob");

        const auto encryptStart = std::chrono::high_resolution_clock::now();
        game.setupDeck();
        const auto encryptEnd = std::chrono::high_resolution_clock::now();

        const auto shuffle1Start = std::chrono::high_resolution_clock::now();
        game.player1Shuffle();
        const auto shuffle1End = std::chrono::high_resolution_clock::now();

        const auto shuffle2Start = std::chrono::high_resolution_clock::now();
        const bool shuffle2Ok = game.player2VerifyAndShuffle();
        const auto shuffle2End = std::chrono::high_resolution_clock::now();
        if (!shuffle2Ok) {
            std::cerr << "Error: Bob's verification/shuffle failed" << std::endl;
            return EXIT_FAILURE;
        }

        const bool verifyOk = game.player1Verify();
        if (!verifyOk) {
            std::cerr << "Error: Alice's final verification failed" << std::endl;
            return EXIT_FAILURE;
        }

        std::cout << "\n\n=== Cooperative Reveal Phase ===" << std::endl;
        std::cout << "Both players must cooperate to reveal any card." << std::endl;
        std::cout << "This ensures neither player knows the deck order alone." << std::endl;

        const auto revealStart = std::chrono::high_resolution_clock::now();
        // Deliberately not revealAllCards(): the demo wants to verify the
        // revealed cards form a full deck (distinctness), which a bare
        // "all revealed" boolean cannot prove.
        std::set<int> seen;
        bool revealOk = true;
        for (int i = 0; i < CardShuffle::DECK_SIZE; ++i) {
            CardShuffle::Card card;
            if (!game.cooperativeReveal(i, card)) {
                revealOk = false;
                break;
            }
            seen.insert(card.toInt());
        }
        const auto revealEnd = std::chrono::high_resolution_clock::now();

        if (!revealOk || seen.size() != static_cast<size_t>(CardShuffle::DECK_SIZE)) {
            std::cerr << "Error: cooperative reveal did not produce a full deck" << std::endl;
            return EXIT_FAILURE;
        }

        const auto totalEnd = std::chrono::high_resolution_clock::now();

        const auto us = [](auto begin, auto end) {
            return std::chrono::duration_cast<std::chrono::microseconds>(end - begin).count();
        };

        std::cout << "\n========================================" << std::endl;
        std::cout << "  Protocol Complete!" << std::endl;
        std::cout << "========================================" << std::endl;

        std::cout << "\n=== Performance Metrics ===" << std::endl;
        std::cout << "Timing (microseconds):" << std::endl;
        std::cout << "  Card encryption (" << CardShuffle::DECK_SIZE
                  << " cards):      " << us(encryptStart, encryptEnd) << std::endl;
        std::cout << "  Alice's shuffle (incl. proof):   " << us(shuffle1Start, shuffle1End)
                  << std::endl;
        std::cout << "  Bob verify + shuffle:            " << us(shuffle2Start, shuffle2End)
                  << std::endl;
        std::cout << "  Cooperative reveal (" << CardShuffle::DECK_SIZE
                  << " cards):   " << us(revealStart, revealEnd) << std::endl;
        std::cout
            << "  Total time:                      "
            << std::chrono::duration_cast<std::chrono::milliseconds>(totalEnd - totalStart).count()
            << " ms" << std::endl;

        std::cout << "\n=== Protocol Summary ===" << std::endl;
        std::cout << "1. Alice and Bob generated independent key pairs" << std::endl;
        std::cout << "2. " << CardShuffle::DECK_SIZE << " cards were encrypted under the joint key"
                  << std::endl;
        std::cout << "3. Alice shuffled the deck and produced a proof" << std::endl;
        std::cout << "4. Bob verified Alice's shuffle, then shuffled again" << std::endl;
        std::cout << "5. Alice verified Bob's shuffle" << std::endl;
        std::cout << "6. Neither player knows the card order alone" << std::endl;
        std::cout << "7. Cards were cooperatively revealed using threshold decryption" << std::endl;
    } catch (const std::exception &e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
