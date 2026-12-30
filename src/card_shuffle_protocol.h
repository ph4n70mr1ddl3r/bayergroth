#ifndef CARD_SHUFFLE_PROTOCOL_H
#define CARD_SHUFFLE_PROTOCOL_H

#include "bayer_groth_shuffle.h"
#include <random>
#include <string>
#include <vector>

namespace CardShuffle {

constexpr int DECK_SIZE = 52;
// Suits/ranks per card: NUM_SUITS * NUM_RANKS == DECK_SIZE, so isValid()
// bounds and fromInt()'s suit/rank split cannot drift from the deck size.
constexpr int NUM_SUITS = 4;
constexpr int NUM_RANKS = 13;
static_assert(NUM_SUITS * NUM_RANKS == DECK_SIZE, "Deck must be suits x ranks");

// Fixed int underlying type: Card::isValid() inspects a stored suit through
// its integer representation (see card_shuffle_protocol.cpp), which requires
// a known representation size.
enum Suit : int { HEARTS, DIAMONDS, CLUBS, SPADES };

struct Card {
    int rank = 0;
    Suit suit = HEARTS;
    // Returns "Unknown" for an invalid card (see isValid()). Not noexcept:
    // building the returned string can fail with bad_alloc, and a noexcept
    // spec would turn that into std::terminate.
    [[nodiscard]] std::string toString() const;
    [[nodiscard]] int toInt() const noexcept;
    [[nodiscard]] bool isValid() const noexcept;
    // Maps value in [0, DECK_SIZE) to a valid card; throws
    // std::invalid_argument outside that range.
    [[nodiscard]] static Card fromInt(int value);
    // Suit enum uses int underlying type; isValid() inspects the integer
    // representation via memcpy to avoid UB from loading a non-enum value
    // through the enum type (UBSan).
};

struct Player {
    std::string name;
    BayerGroth::KeyPair keyPair;
    // Draws this player's secret permutation; reseeded from the OS CSPRNG
    // immediately before every shuffle (see card_shuffle_protocol.cpp).
    std::mt19937_64 rng{};
};

struct ShuffleRound {
    int playerIndex;
    BayerGroth::ShuffleProof proof;
    // The shuffler's own permutation, kept locally (never inside the proof)
    // so the other player can verify against the claimed permutation.
    std::vector<size_t> permutation;
    std::vector<BayerGroth::Ciphertext> inputCards;
    std::vector<BayerGroth::Ciphertext> outputCards;
};

struct DeckState {
    std::vector<BayerGroth::Ciphertext> encryptedCards;
    std::vector<ShuffleRound> shuffleHistory;
    int currentPlayerIndex = 0;
    // Set only by a successful player1Verify(); cooperativeReveal() refuses
    // to run while this is false, so cards cannot be revealed before both
    // shuffles have been verified. Any new shuffle, a fresh setupDeck(), or
    // re-initializing the players clears it again.
    bool finalVerified = false;
};

class TwoPlayerCardShuffle {
  public:
    explicit TwoPlayerCardShuffle(int securityParam = 256);
    ~TwoPlayerCardShuffle() noexcept;

    // Copy and move operations deleted: key pairs and RNG state must not be
    // shared or transferred across instances; construct in place.
    TwoPlayerCardShuffle(const TwoPlayerCardShuffle &) = delete;
    TwoPlayerCardShuffle &operator=(const TwoPlayerCardShuffle &) = delete;
    TwoPlayerCardShuffle(TwoPlayerCardShuffle &&) = delete;
    TwoPlayerCardShuffle &operator=(TwoPlayerCardShuffle &&) = delete;

    // Generates compatible key pairs for both players and replaces any
    // existing players. Drops the current deck and shuffle history (a deck
    // under the old joint key is undecryptable) and re-locks reveal.
    void initializePlayers(const std::string &player1Name, const std::string &player2Name);
    // Deals DECK_SIZE freshly encrypted cards under the joint public key,
    // resetting shuffle history and re-locking reveal. Throws
    // std::runtime_error if initializePlayers() has not run.
    void setupDeck();
    // Player 1 shuffles the current deck with a proof. Throws
    // std::runtime_error before setupDeck(), out of turn, or on an
    // unverified player-2 deck (player1Verify() must run first).
    void player1Shuffle();
    // Verifies player 1's latest round and then shuffles. Returns false on
    // failure or an out-of-order call.
    [[nodiscard]] bool player2VerifyAndShuffle();
    // Verifies player 2's latest round and unlocks cooperativeReveal();
    // re-callable, returns false on failure or an out-of-order call.
    [[nodiscard]] bool player1Verify();
    // Reveals one position; returns false until player1Verify() has
    // succeeded for the current deck state or for an out-of-range position.
    [[nodiscard]] bool cooperativeReveal(int position, Card &card);
    // Reveals positions in order, stopping at the first failed reveal;
    // returns true iff every position was revealed. Prints progress to
    // std::cout like the other demo-facing methods.
    [[nodiscard]] bool revealAllCards();

  private:
    BayerGroth::BayerGrothShuffle shuffler;
    Player player1;
    Player player2;
    DeckState deckState;
    // Set by initializePlayers() once both key pairs are installed. Guards
    // setupDeck() explicitly instead of relying on encrypt() rejecting a
    // joint key built from zero-valued fields.
    bool playersInitialized = false;

    [[nodiscard]] BayerGroth::Ciphertext encryptCard(const BayerGroth::PublicKey &pk,
                                                     const Card &card);
    [[nodiscard]] bool verifyKeyCompatibility(const BayerGroth::KeyPair &keyPair1,
                                              const BayerGroth::KeyPair &keyPair2);
};

} // namespace CardShuffle

#endif // CARD_SHUFFLE_PROTOCOL_H
