#include "card_shuffle_protocol.h"
#include "crypto_utils.h"
#include <iostream>
#include <iomanip>
#include <cstring>
#include <utility>
#include <gmp.h>

namespace CardShuffle {

namespace {

// (Re)seeds an mt19937_64 from the OS CSPRNG. The card protocol's
// permutations are secrets, and mt19937_64 output is predictable from its
// state (624 outputs recover it), so a long-lived RNG seeded once at
// construction would eventually leak later shuffles. Reseeding before
// every shuffle bounds the exposure to a single permutation. The drawn
// bytes are wiped immediately after seeding.
void reseedFromCSPRNG(std::mt19937_64& rng) {
    std::vector<unsigned char> seed_bytes = getRandomBytesFromDevice(32);
    std::seed_seq seed_seq(seed_bytes.begin(), seed_bytes.end());
    rng.seed(seed_seq);
    secureClearBytes(seed_bytes.data(), seed_bytes.size());
}

BayerGroth::PublicKey jointPublicKey(const BayerGroth::KeyPair& keyPair1, const BayerGroth::KeyPair& keyPair2) {
    BayerGroth::PublicKey pk;
    pk.p = keyPair1.pk.p;
    pk.q = keyPair1.pk.q;
    pk.g = keyPair1.pk.g;
    pk.h = BayerGroth::BayerGrothShuffle::modMul(keyPair1.pk.h, keyPair2.pk.h, pk.p);
    return pk;
}

} // namespace

std::string Card::toString() const {
    static const char* const ranks[] = {"A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"};
    static const char* const suits[] = {"♥", "♦", "♣", "♠"};
    if (!isValid()) {
        return "Unknown";
    }
    return std::string(ranks[rank]) + suits[suit];
}

int Card::toInt() const noexcept {
    if (!isValid()) {
        return -1;
    }
    return suit * 13 + rank;
}

bool Card::isValid() const noexcept {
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
    return suit_value >= 0 && suit_value < 4 && rank >= 0 && rank < 13;
}

Card Card::fromInt(int value) {
    if (value < 0 || value >= DECK_SIZE) {
        throw std::invalid_argument("Card value out of range: " + std::to_string(value));
    }
    Card card;
    card.suit = static_cast<Suit>(value / 13);
    card.rank = value % 13;
    return card;
}

TwoPlayerCardShuffle::TwoPlayerCardShuffle(int securityParam_) : shuffler(securityParam_) {
    std::vector<unsigned char> seed1 = getRandomBytesFromDevice(32);
    std::vector<unsigned char> seed2 = getRandomBytesFromDevice(32);
    std::seed_seq seed_seq1(seed1.begin(), seed1.end());
    std::seed_seq seed_seq2(seed2.begin(), seed2.end());
    player1.rng.seed(seed_seq1);
    player2.rng.seed(seed_seq2);
    secureClearBytes(seed1.data(), seed1.size());
    secureClearBytes(seed2.data(), seed2.size());
}

TwoPlayerCardShuffle::~TwoPlayerCardShuffle() noexcept {
    // KeyPair's destructor already clears sk; this is belt-and-braces in case
    // a member keypair is ever destroyed out from under us.
    secureClear(player1.keyPair.sk, player2.keyPair.sk);
}

void TwoPlayerCardShuffle::initializePlayers(const std::string& player1Name, const std::string& player2Name) {
    // Re-initialization replaces both key pairs; any deck encrypted under the
    // previous joint key would be undecryptable, so drop it (and its history)
    // rather than leave stale state behind.
    deckState = DeckState{};

    player1.name = player1Name;
    player2.name = player2Name;

    player1.keyPair = shuffler.generateKeyPair();

    BayerGroth::KeyPair keyPair2;
    keyPair2.pk.p = player1.keyPair.pk.p;
    keyPair2.pk.q = player1.keyPair.pk.q;
    keyPair2.pk.g = player1.keyPair.pk.g;
    // h2 = g^sk2 can only degenerate to 1 when sk2 == 0 (mod q), so drawing
    // sk2 > 1 suffices; the joint-key identity check in
    // verifyKeyCompatibility() remains the backstop.
    do {
        keyPair2.sk = shuffler.generateRandomNumber(keyPair2.pk.q);
    } while (keyPair2.sk <= mpz_class(1));
    keyPair2.pk.h = shuffler.modExp(keyPair2.pk.g, keyPair2.sk, keyPair2.pk.p);
    player2.keyPair = std::move(keyPair2);

    std::cout << "\n=== Player Initialization ===" << std::endl;
    std::cout << player1.name << " generated key pair" << std::endl;
    std::cout << player2.name << " generated key pair" << std::flush;

    if (!verifyKeyCompatibility(player1.keyPair, player2.keyPair)) {
        throw std::runtime_error("Player key incompatibility detected");
    }
}

BayerGroth::Ciphertext TwoPlayerCardShuffle::encryptCard(const BayerGroth::PublicKey& pk, const Card& card) {
    if (!card.isValid()) {
        throw std::invalid_argument("Invalid card: suit and rank must be within valid ranges");
    }
    int cardValue = card.toInt() + 1;
    if (cardValue < 1 || cardValue > DECK_SIZE) {
        throw std::invalid_argument("Invalid card value for encryption");
    }
    return shuffler.encrypt(pk, mpz_class(cardValue));
}

void TwoPlayerCardShuffle::setupDeck() {
    deckState.encryptedCards.clear();
    deckState.shuffleHistory.clear();
    deckState.currentPlayerIndex = 0;
    // A fresh deck has not been shuffled or verified, so revealing must stay
    // locked even if a previous deck was finally verified.
    deckState.finalVerified = false;

    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    std::cout << "\n=== Setting Up Deck ===" << std::endl;
    std::cout << "Encrypting " << DECK_SIZE << " cards with the joint public key..." << std::endl;

    for (int i = 0; i < DECK_SIZE; ++i) {
        Card card = Card::fromInt(i);
        BayerGroth::Ciphertext ct = encryptCard(joint, card);
        deckState.encryptedCards.push_back(ct);
    }

    std::cout << "All cards encrypted and ready for shuffling" << std::endl;
}

// Protocol state machine (tracked by deckState.currentPlayerIndex, the
// shuffle history, and deckState.finalVerified):
//   setupDeck()          -> index 0, history empty, finalVerified = false
//   player1Shuffle()     -> requires index 0 + non-empty deck; sets index 1,
//                           finalVerified = false
//   player2VerifyAndShuffle() -> requires index 1 + a round to verify;
//                           sets index 0, finalVerified = false
//   player1Verify()      -> requires the latest round to be player 2's and
//                           index 0; pure check on success (re-callable) and
//                           sets finalVerified = true
//   cooperativeReveal()  -> requires finalVerified
// Out-of-order calls are rejected instead of silently shuffling the wrong
// deck, verifying the wrong round, or revealing cards before both shuffles
// have been verified.
void TwoPlayerCardShuffle::player1Shuffle() {
    if (deckState.encryptedCards.empty()) {
        throw std::runtime_error("Cannot shuffle: deck not initialized (call setupDeck first)");
    }
    if (deckState.currentPlayerIndex != 0) {
        throw std::runtime_error("Player 1 shuffle out of order (player 2 must act first)");
    }
    // A new shuffle invalidates any earlier final verification.
    deckState.finalVerified = false;
    std::cout << "\n=== " << player1.name << "'s Shuffle ===" << std::endl;

    size_t n = deckState.encryptedCards.size();
    reseedFromCSPRNG(player1.rng);
    std::vector<size_t> permutation = BayerGroth::BayerGrothShuffle::generatePermutation(n, player1.rng);

    std::vector<mpz_class> reencryptionRand(n);
    for (size_t i = 0; i < n; ++i) {
        reencryptionRand[i] = shuffler.generateRandomNumber(player1.keyPair.pk.q);
    }

    std::vector<BayerGroth::Ciphertext> inputCards = deckState.encryptedCards;
    BayerGroth::ShuffleProof proof;
    deckState.encryptedCards = shuffler.shuffle(
        jointPublicKey(player1.keyPair, player2.keyPair),
        inputCards,
        reencryptionRand,
        permutation,
        proof
    );

    ShuffleRound round;
    round.playerIndex = 0;
    round.proof = std::move(proof);
    round.permutation = permutation;
    round.inputCards = inputCards;
    round.outputCards = deckState.encryptedCards;
    deckState.shuffleHistory.push_back(std::move(round));

    deckState.currentPlayerIndex = 1;

    std::cout << player1.name << " shuffled the deck" << std::endl;
    std::cout << "Proof generated for verification" << std::endl;
}

bool TwoPlayerCardShuffle::player2VerifyAndShuffle() {
    std::cout << "\n=== " << player2.name << "'s Turn ===" << std::endl;

    std::cout << "Verifying " << player1.name << "'s shuffle..." << std::endl;

    if (deckState.shuffleHistory.empty()) {
        std::cout << "ERROR: No shuffle to verify!" << std::endl;
        return false;
    }
    if (deckState.currentPlayerIndex != 1) {
        std::cout << "ERROR: Out of order (player 1 must shuffle first)!" << std::endl;
        return false;
    }

    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    // The last round in history is the shuffle under verification; its input
    // is the deck it was asked to shuffle.
    const std::vector<BayerGroth::Ciphertext>& inputBeforeShuffle =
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
    const std::vector<BayerGroth::Ciphertext> shuffleInput = deckState.encryptedCards;
    const size_t n = shuffleInput.size();
    reseedFromCSPRNG(player2.rng);
    std::vector<size_t> permutation = BayerGroth::BayerGrothShuffle::generatePermutation(n, player2.rng);

    std::vector<mpz_class> shuffleRand(n);
    for (size_t i = 0; i < n; ++i) {
        shuffleRand[i] = shuffler.generateRandomNumber(joint.q);
    }

    BayerGroth::ShuffleProof proof;
    std::vector<BayerGroth::Ciphertext> outputCards = shuffler.shuffle(
        joint,
        shuffleInput,
        shuffleRand,
        permutation,
        proof
    );

    ShuffleRound round;
    round.playerIndex = 1;
    round.proof = std::move(proof);
    round.permutation = permutation;
    round.inputCards = shuffleInput;
    round.outputCards = outputCards;
    deckState.shuffleHistory.push_back(std::move(round));

    // The round and the live deck must hold the same output ciphertexts:
    // copy them out of the stored round, which now owns the only copy.
    deckState.encryptedCards = deckState.shuffleHistory.back().outputCards;

    deckState.currentPlayerIndex = 0;
    deckState.finalVerified = false;

    std::cout << player2.name << " shuffled the deck" << std::endl;
    std::cout << "Proof generated for verification" << std::endl;

    return true;
}

bool TwoPlayerCardShuffle::player1Verify() {
    std::cout << "\n=== " << player1.name << "'s Final Verification ===" << std::endl;

    // Only player 2's shuffle (the latest round, with the turn back at
    // player 1) may be finally verified: calling this right after player 1's
    // own shuffle must not "verify" player 1's round as player 2's.
    if (deckState.shuffleHistory.empty() ||
        deckState.shuffleHistory.back().playerIndex != 1 ||
        deckState.currentPlayerIndex != 0) {
        std::cout << "ERROR: No player 2 shuffle to verify (out of order)!" << std::endl;
        return false;
    }

    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    const std::vector<BayerGroth::Ciphertext>& inputBeforeShuffle =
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

bool TwoPlayerCardShuffle::cooperativeReveal(int position, Card& card) {
    // Cards may only be revealed after both shuffles have been verified
    // (player1Verify() succeeded for the current deck state).
    if (!deckState.finalVerified) {
        std::cout << "ERROR: Deck has not been finally verified!" << std::endl;
        return false;
    }
    if (position < 0 || position >= DECK_SIZE) {
        std::cout << "Invalid position!" << std::endl;
        return false;
    }
    if (static_cast<size_t>(position) >= deckState.encryptedCards.size()) {
        std::cout << "Deck not initialized or incomplete!" << std::endl;
        return false;
    }

    std::cout << "\n=== Cooperative Reveal: Position " << position << " ===" << std::endl;

    const BayerGroth::Ciphertext& ct = deckState.encryptedCards[static_cast<size_t>(position)];
    const BayerGroth::PublicKey joint = jointPublicKey(player1.keyPair, player2.keyPair);

    // Verify each secret key matches its public key BEFORE computing any
    // decryption share, so a mismatched key never produces share material.
    const mpz_class g_check1 = shuffler.modExp(joint.g, player1.keyPair.sk, joint.p);
    const bool p1_correct = shuffler.constantTimeEquals(g_check1, player1.keyPair.pk.h);
    if (!p1_correct) {
        std::cout << "ERROR: Player 1's secret key does not match their public key!" << std::endl;
        return false;
    }
    const mpz_class g_check2 = shuffler.modExp(joint.g, player2.keyPair.sk, joint.p);
    const bool p2_correct = shuffler.constantTimeEquals(g_check2, player2.keyPair.pk.h);
    if (!p2_correct) {
        std::cout << "ERROR: Player 2's secret key does not match their public key!" << std::endl;
        return false;
    }

    std::cout << player1.name << " providing decryption share (a^sk1)..." << std::endl;
    mpz_class share1;
    mpz_powm(share1.get_mpz_t(), ct.a.get_mpz_t(), player1.keyPair.sk.get_mpz_t(), joint.p.get_mpz_t());

    std::cout << player2.name << " providing decryption share (a^sk2)..." << std::endl;
    mpz_class share2;
    mpz_powm(share2.get_mpz_t(), ct.a.get_mpz_t(), player2.keyPair.sk.get_mpz_t(), joint.p.get_mpz_t());

    // Non-const: secureClear() below must be able to zero it (there is
    // intentionally no const overload).
    mpz_class combined_share = shuffler.modMul(share1, share2, joint.p);

    std::cout << "Combining shares to reveal card..." << std::endl;

    mpz_class m_inv;
    const bool inv_ok = mpz_invert(m_inv.get_mpz_t(), combined_share.get_mpz_t(), joint.p.get_mpz_t()) != 0;
    mpz_class plaintext = shuffler.modMul(ct.b, m_inv, joint.p);

    // Plaintext is sensitive; clear shares as soon as they are consumed.
    secureClear(share1, share2, combined_share, m_inv);

    if (!inv_ok) {
        std::cout << "ERROR: Failed to compute modular inverse!" << std::endl;
        secureClear(plaintext);
        return false;
    }
    if (plaintext < mpz_class(1) || plaintext > mpz_class(DECK_SIZE)) {
        std::cout << "ERROR: Decrypted value out of valid card range!" << std::endl;
        secureClear(plaintext);
        return false;
    }

    const int value = static_cast<int>(plaintext.get_si()) - 1;
    secureClear(plaintext);

    card = Card::fromInt(value);
    std::cout << "Revealed card: " << card.toString() << std::endl;

    return true;
}

bool TwoPlayerCardShuffle::revealAllCards() {
    std::cout << "\n=== Cooperative Reveal of All Cards ===" << std::endl;
    std::cout << "Cards will be revealed in order (0-" << (DECK_SIZE - 1) << "):" << std::endl;
    std::cout << std::string(50, '-') << std::endl;

    int failures = 0;
    for (int i = 0; i < DECK_SIZE; ++i) {
        Card card;
        if (cooperativeReveal(i, card)) {
            std::cout << "Position " << std::setw(2) << i << ": " << card.toString() << std::flush;
        } else {
            failures++;
            std::cout << "Position " << std::setw(2) << i << ": FAILED" << std::endl;
        }
    }
    std::cout << std::string(50, '-') << std::endl;

    if (failures > 0) {
        std::cout << "WARNING: " << failures << " card(s) could not be revealed" << std::endl;
    }
    return failures == 0;
}

bool TwoPlayerCardShuffle::verifyKeyCompatibility(const BayerGroth::KeyPair& keyPair1, const BayerGroth::KeyPair& keyPair2) {
    const BayerGroth::PublicKey& pk1 = keyPair1.pk;
    const BayerGroth::PublicKey& pk2 = keyPair2.pk;

    bool p_match = shuffler.constantTimeEquals(pk1.p, pk2.p);
    bool q_match = shuffler.constantTimeEquals(pk1.q, pk2.q);
    bool g_match = shuffler.constantTimeEquals(pk1.g, pk2.g);

    bool g1_in_range = pk1.g > mpz_class(1) && pk1.g < pk1.p;
    bool g2_in_range = pk2.g > mpz_class(1) && pk2.g < pk2.p;

    mpz_class g1_q, g2_q;
    mpz_powm(g1_q.get_mpz_t(), pk1.g.get_mpz_t(), pk1.q.get_mpz_t(), pk1.p.get_mpz_t());
    mpz_powm(g2_q.get_mpz_t(), pk2.g.get_mpz_t(), pk2.q.get_mpz_t(), pk2.p.get_mpz_t());
    bool g1_order = shuffler.constantTimeEquals(g1_q, mpz_class(1));
    bool g2_order = shuffler.constantTimeEquals(g2_q, mpz_class(1));
    secureClear(g1_q, g2_q);

    mpz_class h1_g1, h2_g2;
    mpz_powm(h1_g1.get_mpz_t(), pk1.g.get_mpz_t(), keyPair1.sk.get_mpz_t(), pk1.p.get_mpz_t());
    mpz_powm(h2_g2.get_mpz_t(), pk2.g.get_mpz_t(), keyPair2.sk.get_mpz_t(), pk2.p.get_mpz_t());
    bool h1_matches = shuffler.constantTimeEquals(h1_g1, pk1.h);
    bool h2_matches = shuffler.constantTimeEquals(h2_g2, pk2.h);
    secureClear(h1_g1, h2_g2);

    // The joint key h_joint = h1*h2 must not be the identity: otherwise
    // encryption under the joint key would be m * 1 = m (plaintext).
    const mpz_class h_joint = shuffler.modMul(pk1.h, pk2.h, pk1.p);
    const bool joint_h_valid = !shuffler.constantTimeEquals(h_joint, mpz_class(1));

    bool compatible = p_match && q_match && g_match && g1_order && g2_order &&
                      g1_in_range && g2_in_range &&
                      h1_matches && h2_matches && joint_h_valid;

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
        std::cout << "ERROR: Joint public key h is the identity" << std::endl;
    }

    if (compatible) {
        std::cout << "Key compatibility verified: Both players use same p, q, and g" << std::endl;
    }
    return compatible;
}

} // namespace CardShuffle
