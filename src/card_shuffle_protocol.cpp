#include "card_shuffle_protocol.h"
#include "crypto_utils.h"
#include <array>
#include <cstdint>
#include <cstring>
#include <gmp.h>
#include <iostream>
#include <openssl/crypto.h>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

namespace CardShuffle {

namespace {

// Stack-only SeedSeq for seeding mt19937_64 directly from CSPRNG bytes.
// std::seed_seq copies its input into a heap vector whose destructor frees
// the secret seed copy un-wiped; this sequence keeps the seed / expansion
// state in a fixed stack object and wipes it in its destructor on every
// exit path. xoshiro256** expands the 256-bit seed to however many 32-bit
// words the engine requests without allocating.
class CSPRNGSeedSequence {
  public:
    using result_type = std::uint32_t;

    explicit CSPRNGSeedSequence(const unsigned char *bytes) noexcept
    {
        static_assert(4 * sizeof(std::uint64_t) == 32, "CSPRNGSeedSequence expects a 32-byte seed");
        for (size_t i = 0; i < state_.size(); ++i) {
            std::uint64_t word = 0;
            for (size_t j = 0; j < 8; ++j) {
                word = (word << 8) | bytes[i * 8 + j];
            }
            state_[i] = word;
        }
        // xoshiro256** must not be seeded with the all-zero state.
        if ((state_[0] | state_[1] | state_[2] | state_[3]) == 0) {
            state_[0] = 0x9e3779b97f4a7c15ULL;
        }
    }
    ~CSPRNGSeedSequence() noexcept
    {
        OPENSSL_cleanse(state_.data(), sizeof(state_));
    }
    CSPRNGSeedSequence(const CSPRNGSeedSequence &) = delete;
    CSPRNGSeedSequence &operator=(const CSPRNGSeedSequence &) = delete;

    template<typename OutputIt>
    void generate(OutputIt first, OutputIt last) noexcept
    {
        while (first != last) {
            const std::uint64_t value = next64();
            *first++ = static_cast<result_type>(value & 0xFFFFFFFFULL);
            if (first != last) {
                *first++ = static_cast<result_type>(value >> 32);
            }
        }
    }

    static constexpr size_t size() noexcept
    {
        return 4 * sizeof(std::uint64_t) / sizeof(result_type);
    }

  private:
    static std::uint64_t rotateLeft(std::uint64_t value, int bits) noexcept
    {
        return (value << bits) | (value >> (64 - bits));
    }

    std::uint64_t next64() noexcept
    {
        const std::uint64_t result = rotateLeft(state_[1] * 5ULL, 7) * 9ULL;
        const std::uint64_t t = state_[1] << 17;

        state_[2] ^= state_[0];
        state_[3] ^= state_[1];
        state_[1] ^= state_[2];
        state_[0] ^= state_[3];

        state_[2] ^= t;
        state_[3] = rotateLeft(state_[3], 45);
        return result;
    }

    std::array<std::uint64_t, 4> state_{};
};

// (Re)seeds an mt19937_64 from the OS CSPRNG. The card protocol's
// permutations are secrets, and mt19937_64 output is predictable from its
// state (312 64-bit outputs, or 624 32-bit words, recover it), so a
// long-lived RNG seeded once at construction would eventually leak later
// shuffles. Reseeding before every shuffle bounds the exposure to a single
// permutation. The drawn bytes are wiped immediately after seeding, and the
// expansion sequence wipes its own state too, so neither copy survives a
// throw.
void reseedFromCSPRNG(std::mt19937_64 &rng)
{
    static constexpr size_t SEED_BYTES = 32;
    static_assert(SEED_BYTES == CSPRNGSeedSequence::size() * sizeof(std::uint32_t),
                  "Seed length must match the seed sequence's declared size");
    std::vector<unsigned char> seed_bytes = getRandomBytesFromDevice(SEED_BYTES);
    const ScopedSecureClearBytes guard(seed_bytes);
    CSPRNGSeedSequence seed_seq(seed_bytes.data());
    rng.seed(seed_seq);
}

// Overwrites the engine's entire fixed-size state array with a deterministic
// seed, erasing any MT outputs that encoded a drawn secret permutation.
// seed(value) allocates nothing; the catch keeps callers that promise
// noexcept (destructors) safe even if an implementation ever throws.
void wipeRngState(std::mt19937_64 &rng) noexcept
{
    try {
        rng.seed();
    } catch (...) {
    }
}

// Scope guard that wipes an mt19937_64 as soon as its enclosing block exits,
// so the secret permutation's encoding does not stay resident during the
// rest of the shuffle (or on an exception path). The engine is reseeded from
// the CSPRNG before each draw, so it is never reused after being wiped.
class ScopedRngWipe {
  public:
    explicit ScopedRngWipe(std::mt19937_64 &rng) noexcept : rng_(rng)
    {}
    ScopedRngWipe(const ScopedRngWipe &) = delete;
    ScopedRngWipe &operator=(const ScopedRngWipe &) = delete;
    ~ScopedRngWipe() noexcept
    {
        wipeRngState(rng_);
    }

  private:
    std::mt19937_64 &rng_;
};

// The permutations are secret (revealing one reveals the shuffle order), so
// wipe their storage before clearing/freeing the vector instead of leaving
// the order behind in freed heap memory. noexcept: called from destructors.
// Wipe capacity to cover any reserved-but-unused elements.
void wipePermutation(std::vector<size_t> &permutation) noexcept
{
    if (permutation.capacity() > 0 && permutation.data() != nullptr) {
        OPENSSL_cleanse(permutation.data(),
                        static_cast<size_t>(permutation.capacity() * sizeof(size_t)));
    }
    permutation.clear();
}

void wipeShuffleHistory(std::vector<ShuffleRound> &history) noexcept
{
    for (auto &round : history) {
        wipePermutation(round.permutation);
    }
    history.clear();
}

// Joint public key for two-player encryption: same p/q/g (compatibility was
// checked at initialization) with h = h1 * h2 mod p.
BayerGroth::PublicKey jointPublicKey(const BayerGroth::KeyPair &keyPair1,
                                     const BayerGroth::KeyPair &keyPair2)
{
    BayerGroth::PublicKey pk;
    pk.p = keyPair1.pk.p;
    pk.q = keyPair1.pk.q;
    pk.g = keyPair1.pk.g;
    pk.h = BayerGroth::BayerGrothShuffle::modMul(keyPair1.pk.h, keyPair2.pk.h, pk.p);
    return pk;
}

} // namespace

std::string Card::toString() const
{
    static const char *const ranks[] = {"A", "2", "3",  "4", "5", "6", "7",
                                        "8", "9", "10", "J", "Q", "K"};
    static const char *const suits[] = {"♥", "♦", "♣", "♠"};
    if (!isValid()) {
        return "Unknown";
    }
    return std::string(ranks[rank]) + suits[suit];
}

int Card::toInt() const noexcept
{
    if (!isValid()) {
        return -1;
    }
    return suit * NUM_RANKS + rank;
}

bool Card::isValid() const noexcept
{
    // A caller can store an out-of-range suit (Card's fields are public, e.g.
    // static_cast<Suit>(99) when decoding untrusted input). Comparing the
    // enum directly (suit >= 0) loads it, and loading a value that is not a
    // Suit enumerator is undefined behaviour -- UBSan reports it in this
    // very check. Inspect the integer representation instead: memcpy reads
    // the object representation without loading the enum, and Suit's fixed
    // int underlying type makes that representation an int.
    static_assert(sizeof(Suit) == sizeof(int), "Suit must be int-sized for isValid()");
    int suit_value = 0;
    std::memcpy(&suit_value, &suit, sizeof(Suit));
    return suit_value >= 0 && suit_value < NUM_SUITS && rank >= 0 && rank < NUM_RANKS;
}

Card Card::fromInt(int value)
{
    if (value < 0 || value >= DECK_SIZE) {
        throw std::invalid_argument("Card value out of range: " + std::to_string(value));
    }
    Card card;
    card.suit = static_cast<Suit>(value / NUM_RANKS);
    card.rank = value % NUM_RANKS;
    return card;
}

TwoPlayerCardShuffle::TwoPlayerCardShuffle(int securityParam_) : shuffler(securityParam_)
{
    // No seeding here: both mt19937_64 members are reseeded from the CSPRNG
    // immediately before every shuffle (reseedFromCSPRNG above), so any
    // construction-time seed would be dead state -- and a long-lived
    // MT19937 state is recoverable from its output, which is exactly what
    // the per-shuffle reseed bounds. The members stay default-initialized
    // until first use; every shuffle path reseeds before drawing.
}

TwoPlayerCardShuffle::~TwoPlayerCardShuffle() noexcept
{
    // KeyPair's destructor already clears sk; this is belt-and-braces in case
    // a member keypair is ever destroyed out from under us.
    secureClear(player1.keyPair.sk, player2.keyPair.sk);
    // The stored permutations are secret shuffle orders: wipe them before
    // member destruction frees their heap storage.
    wipeShuffleHistory(deckState.shuffleHistory);
    // Belt-and-braces overwrite of both engine states (each draw already
    // wipes its RNG via ScopedRngWipe): the last permutation's MT encoding
    // must not remain in the freed object on any exit path.
    wipeRngState(player1.rng);
    wipeRngState(player2.rng);
}

void TwoPlayerCardShuffle::initializePlayers(const std::string &player1Name,
                                             const std::string &player2Name)
{
    // Generate and check both key pairs BEFORE committing any state: if key
    // generation or the compatibility check throws, the previous players and
    // deck remain untouched instead of leaving a half-replaced pair behind
    // (a move-assigned player1 keypair under a stale player2 keypair).
    BayerGroth::KeyPair keyPair1 = shuffler.generateKeyPair();

    BayerGroth::KeyPair keyPair2;
    keyPair2.pk.p = keyPair1.pk.p;
    keyPair2.pk.q = keyPair1.pk.q;
    keyPair2.pk.g = keyPair1.pk.g;
    // Draw sk2 > 1 (sk2 == 0 gives h2 == 1; sk2 == 1 gives h2 == g) and
    // reject the negligible joint-key degeneracies h1*h2 == 1 or g, which
    // would make the joint key unusable/insecure (isValidPublicKey() rejects
    // h == 1 and h == g). verifyKeyCompatibility() remains the backstop.
    mpz_class sk2_candidate;
    // Guard the candidate from birth: it becomes player 2's secret key, so
    // the copy that stays behind after copying it into keyPair2.sk must be
    // wiped on every exit path (including a throw from generateRandomNumber
    // on a later iteration -- assignment happens before the re-draw).
    const ScopedSecureClear sk2_guard(sk2_candidate);
    mpz_class h2_candidate;
    mpz_class joint_h_candidate;
    do {
        // Wipe the previous attempt's candidate before mpz_class move-assignment
        // swaps its limbs into an unguarded temporary.
        secureClearMpz(sk2_candidate);
        do {
            sk2_candidate = shuffler.generateRandomNumber(keyPair2.pk.q);
        } while (sk2_candidate <= mpz_class(1));
        h2_candidate = shuffler.modExp(keyPair2.pk.g, sk2_candidate, keyPair2.pk.p);
        joint_h_candidate = shuffler.modMul(keyPair1.pk.h, h2_candidate, keyPair2.pk.p);
    } while (joint_h_candidate == mpz_class(1) || joint_h_candidate == keyPair2.pk.g);
    keyPair2.sk = sk2_candidate;
    secureClearMpz(sk2_candidate);
    keyPair2.pk.h = h2_candidate;

    if (!verifyKeyCompatibility(keyPair1, keyPair2)) {
        throw std::runtime_error("Player key incompatibility detected");
    }

    // Prepare the new names before touching live state: string assignment
    // can allocate and throw, which would otherwise leave a half-committed
    // player/name/key combination after the deck was already dropped.
    // swap() and the KeyPair moves below are noexcept, so once the wipe
    // starts the commit cannot fail part-way through.
    std::string newName1(player1Name);
    std::string newName2(player2Name);

    // Commit: install the new names and keys together. Re-initialization
    // replaces both key pairs; any deck encrypted under the previous joint
    // key would be undecryptable, so drop it (and its history) rather than
    // leave stale state behind.
    wipeShuffleHistory(deckState.shuffleHistory);
    deckState = DeckState{};
    player1.name.swap(newName1);
    player2.name.swap(newName2);
    player1.keyPair = std::move(keyPair1);
    player2.keyPair = std::move(keyPair2);
    playersInitialized = true;

    std::cout << "\n=== Player Initialization ===" << std::endl;
    std::cout << player1.name << " generated key pair" << std::endl;
    std::cout << player2.name << " generated key pair" << std::endl;
}

BayerGroth::Ciphertext TwoPlayerCardShuffle::encryptCard(const BayerGroth::PublicKey &pk,
                                                         const Card &card)
{
    if (!card.isValid()) {
        throw std::invalid_argument("Invalid card: suit and rank must be within valid ranges");
    }
    int cardValue = card.toInt() + 1;
    if (cardValue < 1 || cardValue > DECK_SIZE) {
        throw std::invalid_argument("Invalid card value for encryption");
    }
    return shuffler.encrypt(pk, mpz_class(cardValue));
}

void TwoPlayerCardShuffle::setupDeck()
{
    if (!playersInitialized) {
        throw std::runtime_error("Players not initialized (call initializePlayers first)");
    }
    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    std::cout << "\n=== Setting Up Deck ===" << std::endl;
    std::cout << "Encrypting " << DECK_SIZE << " cards with the joint public key..." << std::endl;

    // Build into a local vector and commit only on full success: clearing the
    // live deck up front would leave a truncated deck behind if encryption
    // throws part-way through, and that truncated deck could then pass
    // player1Shuffle's emptiness check.
    std::vector<BayerGroth::Ciphertext> fresh;
    fresh.reserve(DECK_SIZE);
    for (int i = 0; i < DECK_SIZE; ++i) {
        Card card = Card::fromInt(i);
        fresh.push_back(encryptCard(joint, card));
    }

    deckState.encryptedCards = std::move(fresh);
    wipeShuffleHistory(deckState.shuffleHistory);
    deckState.currentPlayerIndex = 0;
    // A fresh deck has not been shuffled or verified, so revealing must stay
    // locked even if a previous deck was finally verified.
    deckState.finalVerified = false;

    std::cout << "All cards encrypted and ready for shuffling" << std::endl;
}

// Protocol state machine (tracked by deckState.currentPlayerIndex, the
// shuffle history, and deckState.finalVerified):
//   setupDeck()          -> index 0, history empty, finalVerified = false
//   player1Shuffle()     -> requires index 0 + non-empty deck + no unverified
//                           player-2 round; sets index 1, finalVerified = false
//   player2VerifyAndShuffle() -> requires index 1 + a player-1 round to verify;
//                           sets index 0, finalVerified = false
//   player1Verify()      -> requires the latest round to be player 2's and
//                           index 0; pure check on success (re-callable) and
//                           sets finalVerified = true
//   cooperativeReveal()  -> requires finalVerified
// Out-of-order calls are rejected instead of silently shuffling the wrong
// deck, verifying the wrong round, or revealing cards before both shuffles
// have been verified.
void TwoPlayerCardShuffle::player1Shuffle()
{
    if (deckState.encryptedCards.empty()) {
        throw std::runtime_error("Cannot shuffle: deck not initialized (call setupDeck first)");
    }
    if (deckState.currentPlayerIndex != 0) {
        // currentPlayerIndex == 1 means player 2's turn; player 1 must wait for
        // player 2 to verify and shuffle before shuffling again.
        throw std::runtime_error("Player 1 shuffle out of order: not player 1's turn");
    }
    // If the latest round is player 2's, player 1 must verify it first.
    // Starting a new shuffle directly on an unverified player-2 deck would
    // let player 2 substitute arbitrary ciphertexts and have them carried
    // through a subsequently verified shuffle chain without ever being
    // checked against the original deck.
    if (!deckState.shuffleHistory.empty() && !deckState.finalVerified) {
        throw std::runtime_error("Player 1 shuffle out of order: player 2's shuffle has not been "
                                 "verified yet (call player1Verify first)");
    }
    std::cout << "\n=== " << player1.name << "'s Shuffle ===" << std::endl;

    const size_t n = deckState.encryptedCards.size();
    std::vector<size_t> permutation;
    // Guard the secret permutation from birth so every exit path (including
    // a throw from shuffle() below) wipes it; the moved-from copy is also
    // wiped right after it is handed to the round history.
    const ScopedSecureClearPermutation permutation_guard(permutation);
    {
        // Wipe the MT state immediately after the draw (and if it throws), so
        // the secret permutation's state encoding does not outlive this block.
        const ScopedRngWipe rng_guard(player1.rng);
        reseedFromCSPRNG(player1.rng);
        permutation = BayerGroth::BayerGrothShuffle::generatePermutation(n, player1.rng);
    }
    // The re-encryption randomness is secret exponent material: guard it so
    // a throw from shuffle() (after the draws) wipes it instead of leaving
    // it in the freed heap buffer.
    std::vector<mpz_class> reencryptionRand;
    reencryptionRand.reserve(n);
    const ScopedSecureClearVector rand_guard(reencryptionRand);
    for (size_t i = 0; i < n; ++i) {
        reencryptionRand.push_back(shuffler.generateRandomNumber(player1.keyPair.pk.q));
    }

    BayerGroth::ShuffleProof proof;
    // Shuffle into a local output first (as player2VerifyAndShuffle does):
    // assigning straight into deckState.encryptedCards would leave the live
    // deck replaced with no recorded round if the history push_back throws.
    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);
    std::vector<BayerGroth::Ciphertext> outputCards =
        shuffler.shuffle(joint, deckState.encryptedCards, reencryptionRand, permutation, proof);

    ShuffleRound round;
    round.playerIndex = 0;
    round.proof = std::move(proof);
    round.outputCards = outputCards;
    // Reserve before transferring the secret permutation or the live input
    // deck: if the copy above or this reserve throws, the guarded local
    // permutation still owns the secret, and the live deck and history are
    // untouched. After this point nothing can throw (ShuffleRound moves are
    // noexcept and capacity is reserved), so push_back cannot fail with the
    // secret moved into an unguarded local round whose destructor would free
    // it without wiping.
    static_assert(std::is_nothrow_move_constructible_v<ShuffleRound>,
                  "ShuffleRound push_back must not throw after moving the deck");
    deckState.shuffleHistory.reserve(deckState.shuffleHistory.size() + 1);
    round.permutation = std::move(permutation);
    // The moved-from vector may still hold secret permutation data (its
    // state is unspecified after the move); wipe it now, while
    // permutation_guard above remains the throw-path safety net.
    wipePermutation(permutation);
    round.inputCards = std::move(deckState.encryptedCards);
    deckState.shuffleHistory.push_back(std::move(round));

    deckState.encryptedCards = std::move(outputCards);
    // A new shuffle invalidates any earlier final verification; only now
    // that the round is committed do we lock reveal and hand the turn over.
    deckState.finalVerified = false;
    deckState.currentPlayerIndex = 1;

    std::cout << player1.name << " shuffled the deck" << std::endl;
    std::cout << "Proof generated for verification" << std::endl;
}

bool TwoPlayerCardShuffle::player2VerifyAndShuffle()
{
    std::cout << "\n=== " << player2.name << "'s Turn ===" << std::endl;

    std::cout << "Verifying " << player1.name << "'s shuffle..." << std::endl;

    if (deckState.shuffleHistory.empty()) {
        std::cout << "ERROR: No shuffle to verify!" << std::endl;
        return false;
    }
    if (deckState.encryptedCards.empty()) {
        std::cout << "ERROR: Deck is empty (no cards to verify and shuffle)" << std::endl;
        return false;
    }
    if (deckState.currentPlayerIndex != 1) {
        std::cout << "ERROR: Out of order - not player 2's turn (player 1 must shuffle first)"
                  << std::endl;
        return false;
    }
    if (deckState.shuffleHistory.back().playerIndex != 0) {
        std::cout << "ERROR: Latest round is not player 1's shuffle!" << std::endl;
        return false;
    }

    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    // The last round in history is the shuffle under verification; its input
    // is the deck it was asked to shuffle.
    const std::vector<BayerGroth::Ciphertext> &inputBeforeShuffle =
        deckState.shuffleHistory.back().inputCards;

    if (!shuffler.verify(joint, inputBeforeShuffle, deckState.encryptedCards,
                         deckState.shuffleHistory.back().permutation,
                         deckState.shuffleHistory.back().proof)) {
        std::cout << "ERROR: Verification failed!" << std::endl;
        return false;
    }
    std::cout << "Verification successful!" << std::endl;

    // Shuffle player 1's verified output directly. shuffle() already performs
    // re-encryption with the provided randomness, so a separate manual
    // re-encryption step would be redundant and would create an unproven gap
    // where a malicious player could substitute a different deck.
    std::cout << "Shuffling deck..." << std::endl;
    const size_t n = deckState.encryptedCards.size();
    std::vector<size_t> permutation;
    // Guard the secret permutation from birth so every exit path (including
    // a throw from shuffle() below) wipes it; the moved-from copy is also
    // wiped right after it is handed to the round history.
    const ScopedSecureClearPermutation permutation_guard(permutation);
    {
        // Wipe the MT state immediately after the draw (and if it throws), so
        // the secret permutation's state encoding does not outlive this block.
        const ScopedRngWipe rng_guard(player2.rng);
        reseedFromCSPRNG(player2.rng);
        permutation = BayerGroth::BayerGrothShuffle::generatePermutation(n, player2.rng);
    }
    // The shuffle randomness is secret exponent material: guard it so a
    // throw from shuffle() (after the draws) wipes it instead of leaving it
    // in the freed heap buffer.
    std::vector<mpz_class> shuffleRand;
    shuffleRand.reserve(n);
    const ScopedSecureClearVector rand_guard(shuffleRand);
    for (size_t i = 0; i < n; ++i) {
        shuffleRand.push_back(shuffler.generateRandomNumber(joint.q));
    }

    BayerGroth::ShuffleProof proof;
    std::vector<BayerGroth::Ciphertext> outputCards =
        shuffler.shuffle(joint, deckState.encryptedCards, shuffleRand, permutation, proof);

    ShuffleRound round;
    round.playerIndex = 1;
    round.proof = std::move(proof);
    round.outputCards = outputCards;
    // As in player1Shuffle(): reserve before moving the guarded local
    // permutation or the live input deck, so a throw from the copy or
    // reserve leaves both in place and nothing can throw after the move.
    static_assert(std::is_nothrow_move_constructible_v<ShuffleRound>,
                  "ShuffleRound push_back must not throw after moving the deck");
    deckState.shuffleHistory.reserve(deckState.shuffleHistory.size() + 1);
    round.permutation = std::move(permutation);
    // The moved-from vector may still hold secret permutation data (its
    // state is unspecified after the move); wipe it now, while
    // permutation_guard above remains the throw-path safety net.
    wipePermutation(permutation);
    round.inputCards = std::move(deckState.encryptedCards);
    deckState.shuffleHistory.push_back(std::move(round));

    // The round and the live deck must both hold the output ciphertexts
    // (the round keeps its own copy; the live deck takes the local vector).
    deckState.encryptedCards = std::move(outputCards);

    deckState.currentPlayerIndex = 0;
    deckState.finalVerified = false;

    std::cout << player2.name << " shuffled the deck" << std::endl;
    std::cout << "Proof generated for verification" << std::endl;

    return true;
}

bool TwoPlayerCardShuffle::player1Verify()
{
    std::cout << "\n=== " << player1.name << "'s Final Verification ===" << std::endl;

    // Only player 2's shuffle (the latest round, with the turn back at
    // player 1) may be finally verified: calling this right after player 1's
    // own shuffle must not "verify" player 1's round as player 2's.
    if (deckState.shuffleHistory.empty() || deckState.shuffleHistory.back().playerIndex != 1 ||
        deckState.currentPlayerIndex != 0) {
        std::cout << "ERROR: No player 2 shuffle available for verification (out of order)!"
                  << std::endl;
        return false;
    }

    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    const std::vector<BayerGroth::Ciphertext> &inputBeforeShuffle =
        deckState.shuffleHistory.back().inputCards;

    std::cout << "Verifying " << player2.name << "'s shuffle..." << std::endl;
    if (!shuffler.verify(joint, inputBeforeShuffle, deckState.encryptedCards,
                         deckState.shuffleHistory.back().permutation,
                         deckState.shuffleHistory.back().proof)) {
        std::cout << "ERROR: Verification failed!" << std::endl;
        return false;
    }
    std::cout << "Verification successful!" << std::endl;
    std::cout << "\n*** Both players have verified the shuffle ***" << std::endl;
    std::cout << "*** Neither player knows the card order ***" << std::endl;
    std::cout << "*** Cards must be cooperatively revealed ***" << std::endl;

    // Unlock cooperativeReveal() for this deck state.
    deckState.finalVerified = true;
    return true;
}

bool TwoPlayerCardShuffle::cooperativeReveal(int position, Card &card)
{
    // Cards may only be revealed after both shuffles have been verified
    // (player1Verify() succeeded for the current deck state).
    if (!deckState.finalVerified) {
        std::cout << "ERROR: Deck has not been finally verified!" << std::endl;
        return false;
    }
    if (position < 0 || static_cast<size_t>(position) >= deckState.encryptedCards.size()) {
        std::cout << "Invalid position!" << std::endl;
        return false;
    }

    std::cout << "\n=== Cooperative Reveal: Position " << position << " ===" << std::endl;

    const BayerGroth::Ciphertext &ct = deckState.encryptedCards[static_cast<size_t>(position)];
    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    // Verify each secret key matches its public key BEFORE computing any
    // decryption share, so a mismatched key never produces share material.
    // g^sk is secret-derived; guard it from birth and clear it as soon as
    // the comparison is done so it does not outlive the check.
    mpz_class g_check1;
    const ScopedSecureClear g_check1_guard(g_check1);
    g_check1 = shuffler.modExp(joint.g, player1.keyPair.sk, joint.p);
    const bool p1_correct = shuffler.constantTimeEquals(g_check1, player1.keyPair.pk.h);
    secureClear(g_check1);
    if (!p1_correct) {
        std::cout << "ERROR: Player 1's secret key does not match their public key!" << std::endl;
        return false;
    }
    mpz_class g_check2;
    const ScopedSecureClear g_check2_guard(g_check2);
    g_check2 = shuffler.modExp(joint.g, player2.keyPair.sk, joint.p);
    const bool p2_correct = shuffler.constantTimeEquals(g_check2, player2.keyPair.pk.h);
    secureClear(g_check2);
    if (!p2_correct) {
        std::cout << "ERROR: Player 2's secret key does not match their public key!" << std::endl;
        return false;
    }

    // The shares and their combination are secret-derived: guard each from
    // birth so a throw from a later powm/modMul still wipes the ones
    // already computed instead of leaving them in freed heap memory. (The
    // explicit secureClear below still runs for the success path; the
    // guards make the throw paths safe too.)
    std::cout << player1.name << " providing decryption share (a^sk1)..." << std::endl;
    mpz_class share1;
    const ScopedSecureClear share1_guard(share1);
    mpz_powm(share1.get_mpz_t(), ct.a.get_mpz_t(), player1.keyPair.sk.get_mpz_t(),
             joint.p.get_mpz_t());

    std::cout << player2.name << " providing decryption share (a^sk2)..." << std::endl;
    mpz_class share2;
    const ScopedSecureClear share2_guard(share2);
    mpz_powm(share2.get_mpz_t(), ct.a.get_mpz_t(), player2.keyPair.sk.get_mpz_t(),
             joint.p.get_mpz_t());

    // Non-const: secureClear() below must be able to zero it (there is
    // intentionally no const overload). Guarded from birth (before the
    // assignment) so every exit path wipes it.
    mpz_class combined_share;
    const ScopedSecureClear combined_share_guard(combined_share);
    combined_share = shuffler.modMul(share1, share2, joint.p);

    std::cout << "Combining shares to reveal card..." << std::endl;

    mpz_class m_inv;
    const ScopedSecureClear m_inv_guard(m_inv);
    const bool inv_ok =
        mpz_invert(m_inv.get_mpz_t(), combined_share.get_mpz_t(), joint.p.get_mpz_t()) != 0;
    if (!inv_ok) {
        // Check before using m_inv: a failed inverse leaves m_inv at 0, and
        // multiplying ct.b by it would produce a bogus plaintext. The
        // guards still wipe share1/share2/combined_share/m_inv on return.
        std::cout << "ERROR: Failed to compute modular inverse!" << std::endl;
        return false;
    }
    // Guarded from birth: the plaintext is sensitive, so every exit path
    // (including a throw from Card::fromInt below) wipes it instead of
    // leaving it in the freed heap buffer.
    mpz_class plaintext;
    const ScopedSecureClear plaintext_guard(plaintext);
    plaintext = shuffler.modMul(ct.b, m_inv, joint.p);

    // Clear shares as soon as they are consumed.
    secureClear(share1, share2, combined_share, m_inv);
    // encryptCard() encodes cards as plaintexts in [1, DECK_SIZE]; anything
    // outside that range after decryption means the deck is not ours.
    if (plaintext < mpz_class(1) || plaintext > mpz_class(DECK_SIZE)) {
        std::cout << "ERROR: Decrypted value out of valid card range!" << std::endl;
        return false;
    }

    const int value = static_cast<int>(plaintext.get_si()) - 1;

    card = Card::fromInt(value);
    std::cout << "Revealed card: " << card.toString() << std::endl;

    return true;
}

bool TwoPlayerCardShuffle::revealAllCards()
{
    std::cout << "\n=== Cooperative Reveal of All Cards ===" << std::endl;
    std::cout << "Cards will be revealed in order (0-" << (DECK_SIZE - 1) << "):" << std::endl;
    std::cout << std::string(50, '-') << std::endl;

    if (!deckState.finalVerified) {
        std::cout << "ERROR: Deck has not been finally verified!" << std::endl;
        std::cout << std::string(50, '-') << std::endl;
        return false;
    }

    for (size_t i = 0; i < static_cast<size_t>(DECK_SIZE); ++i) {
        Card card;
        if (!cooperativeReveal(static_cast<int>(i), card)) {
            // A systemic failure (e.g. key mismatch) will not recover for
            // later positions; stop at the first failure.
            std::cout << std::string(50, '-') << std::endl;
            std::cout << "WARNING: Reveal stopped at position " << i << std::endl;
            return false;
        }
    }
    std::cout << std::string(50, '-') << std::endl;
    return true;
}

bool TwoPlayerCardShuffle::verifyKeyCompatibility(const BayerGroth::KeyPair &keyPair1,
                                                  const BayerGroth::KeyPair &keyPair2)
{
    const BayerGroth::PublicKey &pk1 = keyPair1.pk;
    const BayerGroth::PublicKey &pk2 = keyPair2.pk;

    // p/q/g are public parameters, so plain equality is used (matching
    // verifyEquations): constantTimeEquals is reserved for comparisons
    // whose outcome could leak a secret (the g^sk checks below).
    bool p_match = pk1.p == pk2.p;
    bool q_match = pk1.q == pk2.q;
    bool g_match = pk1.g == pk2.g;

    bool g1_in_range = pk1.g > mpz_class(1) && pk1.g < pk1.p;
    bool g2_in_range = pk2.g > mpz_class(1) && pk2.g < pk2.p;

    mpz_class g1_q, g2_q;
    mpz_powm(g1_q.get_mpz_t(), pk1.g.get_mpz_t(), pk1.q.get_mpz_t(), pk1.p.get_mpz_t());
    mpz_powm(g2_q.get_mpz_t(), pk2.g.get_mpz_t(), pk2.q.get_mpz_t(), pk2.p.get_mpz_t());
    bool g1_order = g1_q == mpz_class(1);
    bool g2_order = g2_q == mpz_class(1);
    secureClear(g1_q, g2_q);

    // h1_g1/h2_g2 are secret-derived (g^sk) and guarded from birth like the
    // reveal checks, so every exit path wipes them; clear them again as soon
    // as both comparisons are done.
    mpz_class h1_g1, h2_g2;
    const ScopedSecureClear h1_g1_guard(h1_g1);
    const ScopedSecureClear h2_g2_guard(h2_g2);
    mpz_powm(h1_g1.get_mpz_t(), pk1.g.get_mpz_t(), keyPair1.sk.get_mpz_t(), pk1.p.get_mpz_t());
    mpz_powm(h2_g2.get_mpz_t(), pk2.g.get_mpz_t(), keyPair2.sk.get_mpz_t(), pk2.p.get_mpz_t());
    bool h1_matches = shuffler.constantTimeEquals(h1_g1, pk1.h);
    bool h2_matches = shuffler.constantTimeEquals(h2_g2, pk2.h);
    secureClear(h1_g1, h2_g2);

    // The joint key h_joint = h1*h2 must not be the identity (otherwise
    // encryption under the joint key would be m * 1 = m, plaintext) nor g
    // (which would mean the joint secret key is 1, which is publicly
    // derivable). isValidPublicKey() rejects both h == 1 and h == g.
    const mpz_class h_joint = shuffler.modMul(pk1.h, pk2.h, pk1.p);
    const bool joint_h_valid = h_joint != mpz_class(1) && h_joint != pk1.g;

    bool compatible = p_match && q_match && g_match && g1_order && g2_order && g1_in_range &&
                      g2_in_range && h1_matches && h2_matches && joint_h_valid;

    if (!p_match) {
        std::cout << "ERROR: Players have different prime modulus p" << std::endl;
    }
    if (!q_match) {
        std::cout << "ERROR: Players have different subgroup order q" << std::endl;
    }
    if (!g_match) {
        std::cout << "ERROR: Players have different generator g" << std::endl;
    }
    if (!g1_order || !g2_order) {
        std::cout << "ERROR: Generator g does not have order q" << std::endl;
    }
    if (!g1_in_range || !g2_in_range) {
        std::cout << "ERROR: Generator g is not in the valid range" << std::endl;
    }
    if (!h1_matches) {
        std::cout << "ERROR: Player 1's secret key does not match their public key" << std::endl;
    }
    if (!h2_matches) {
        std::cout << "ERROR: Player 2's secret key does not match their public key" << std::endl;
    }
    if (!joint_h_valid) {
        std::cout << "ERROR: Joint public key h is degenerate (equals 1 or g)" << std::endl;
    }

    if (compatible) {
        std::cout << "Key compatibility verified: Both players use same p, q, and g" << std::endl;
    }
    return compatible;
}

} // namespace CardShuffle
