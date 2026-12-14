#include "bayer_groth_shuffle.h"
#include "crypto_utils.h"
#include <iostream>
#include <numeric>
#include <random>
#include <vector>

using namespace BayerGroth;

namespace {

bool check(bool condition, const char *message)
{
    std::cout << "  " << (condition ? "PASS" : "FAIL") << ": " << message << std::endl;
    return condition;
}

// A fresh CSPRNG-derived seed for a one-shot mt19937_64 permutation draw.
std::mt19937_64::result_type seedFromCSPRNG()
{
    auto seed_bytes = getRandomBytesFromDevice(sizeof(std::mt19937_64::result_type));
    const ScopedSecureClearBytes guard(seed_bytes);
    std::mt19937_64::result_type seed = 0;
    for (unsigned char byte : seed_bytes) {
        seed = static_cast<std::mt19937_64::result_type>(seed * 256 + byte);
    }
    return seed;
}

KeyPair makeCompatibleKeyPair(const KeyPair &base, BayerGrothShuffle &shuffler)
{
    KeyPair other;
    other.pk.p = base.pk.p;
    other.pk.q = base.pk.q;
    other.pk.g = base.pk.g;
    do {
        other.sk = shuffler.generateRandomNumber(other.pk.q);
    } while (other.sk <= mpz_class(1));
    other.pk.h = shuffler.modExp(other.pk.g, other.sk, other.pk.p);
    return other;
}

PublicKey jointPublicKey(const KeyPair &a, const KeyPair &b)
{
    PublicKey pk;
    pk.p = a.pk.p;
    pk.q = a.pk.q;
    pk.g = a.pk.g;
    pk.h = BayerGrothShuffle::modMul(a.pk.h, b.pk.h, pk.p);
    return pk;
}

} // namespace

int main()
{
    BayerGrothShuffle shuffler(256);

    const KeyPair alice = shuffler.generateKeyPair();
    const KeyPair bob = makeCompatibleKeyPair(alice, shuffler);
    const PublicKey joint = jointPublicKey(alice, bob);

    // Build a small "deck" (values 1..6).
    std::vector<Ciphertext> deck;
    for (int i = 1; i <= 6; ++i) {
        deck.push_back(shuffler.encrypt(joint, mpz_class(i)));
    }

    // Player 1 shuffles honestly. Draw the secret permutation directly
    // (fresh CSPRNG-seeded engine, shuffled in place) rather than through
    // generatePermutation's caller-engine parameter.
    std::vector<size_t> perm1(deck.size());
    std::iota(perm1.begin(), perm1.end(), size_t{0});
    {
        std::mt19937_64 rng(seedFromCSPRNG());
        std::shuffle(perm1.begin(), perm1.end(), rng);
    }
    std::vector<mpz_class> rand1(deck.size());
    for (size_t i = 0; i < deck.size(); ++i) {
        rand1[i] = shuffler.generateRandomNumber(joint.q);
    }
    ShuffleProof proof1;
    std::vector<Ciphertext> player1Output = shuffler.shuffle(joint, deck, rand1, perm1, proof1);

    bool ok = true;
    ok &= check(shuffler.verify(joint, deck, player1Output, perm1, proof1),
                "player 1 shuffle verifies against the original deck");

    // Malicious player 2: substitute a completely different deck, then honestly
    // shuffle that substituted deck. The shuffle proof is internally valid, but
    // it must NOT be accepted as a shuffle of player 1's actual output.
    std::vector<Ciphertext> substitutedDeck;
    for (int i = 6; i >= 1; --i) { // attacker-chosen plaintext order
        substitutedDeck.push_back(shuffler.encrypt(joint, mpz_class(i)));
    }
    std::vector<size_t> permBad(substitutedDeck.size());
    std::iota(permBad.begin(), permBad.end(), size_t{0});
    {
        std::mt19937_64 rng(seedFromCSPRNG());
        std::shuffle(permBad.begin(), permBad.end(), rng);
    }
    std::vector<mpz_class> randBad(substitutedDeck.size());
    for (size_t i = 0; i < substitutedDeck.size(); ++i) {
        randBad[i] = shuffler.generateRandomNumber(joint.q);
    }
    ShuffleProof badProof;
    std::vector<Ciphertext> badOutput =
        shuffler.shuffle(joint, substitutedDeck, randBad, permBad, badProof);

    ok &= check(shuffler.verify(joint, substitutedDeck, badOutput, permBad, badProof),
                "malicious shuffle proof is internally valid for the substituted deck");
    ok &= check(
        !shuffler.verify(joint, player1Output, badOutput, permBad, badProof),
        "malicious substituted-deck shuffle is rejected when verified against player 1's output");

    // Honest player 2: shuffle player 1's actual output directly. shuffle()
    // already performs re-encryption, so no separate manual re-encryption step
    // is needed (and a separate unproven step would allow substitution).
    std::vector<size_t> perm2(player1Output.size());
    std::iota(perm2.begin(), perm2.end(), size_t{0});
    {
        std::mt19937_64 rng(seedFromCSPRNG());
        std::shuffle(perm2.begin(), perm2.end(), rng);
    }
    std::vector<mpz_class> rand2(player1Output.size());
    for (size_t i = 0; i < player1Output.size(); ++i) {
        rand2[i] = shuffler.generateRandomNumber(joint.q);
    }
    ShuffleProof proof2;
    std::vector<Ciphertext> player2Output =
        shuffler.shuffle(joint, player1Output, rand2, perm2, proof2);

    ok &= check(shuffler.verify(joint, player1Output, player2Output, perm2, proof2),
                "honest player 2 shuffle verifies against player 1's actual output");

    // Sanity: cooperative decryption of the final deck yields a permutation of 1..6.
    std::vector<int> seen(7, 0);
    bool decryptOk = true;
    for (size_t i = 0; i < player2Output.size(); ++i) {
        const Ciphertext &ct = player2Output[i];
        mpz_class share1;
        mpz_powm(share1.get_mpz_t(), ct.a.get_mpz_t(), alice.sk.get_mpz_t(), joint.p.get_mpz_t());
        mpz_class share2;
        mpz_powm(share2.get_mpz_t(), ct.a.get_mpz_t(), bob.sk.get_mpz_t(), joint.p.get_mpz_t());
        mpz_class combined = BayerGrothShuffle::modMul(share1, share2, joint.p);
        mpz_class inv;
        if (mpz_invert(inv.get_mpz_t(), combined.get_mpz_t(), joint.p.get_mpz_t()) == 0) {
            decryptOk = false;
            break;
        }
        mpz_class plain = (ct.b * inv) % joint.p;
        int v = static_cast<int>(plain.get_si());
        if (v < 1 || v > 6) {
            decryptOk = false;
            break;
        }
        seen[v] += 1;
    }
    bool isPermutation = decryptOk;
    for (int v = 1; v <= 6; ++v) {
        if (seen[v] != 1) {
            isPermutation = false;
            break;
        }
    }
    ok &= check(isPermutation,
                "final cooperatively decrypted deck is a permutation of the original values");

    std::cout << (ok ? "All player2 shuffle binding tests passed"
                     : "Player2 shuffle binding tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
