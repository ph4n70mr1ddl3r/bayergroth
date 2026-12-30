#include "bayer_groth_shuffle.h"
#include "test_support.h"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace BayerGroth;

int main()
{
    BayerGrothShuffle shuffler(256);
    const KeyPair key = shuffler.generateKeyPair();
    const PublicKey &pk = key.pk;

    // p-1 == -1 (mod p) has multiplicative order 2: it lies in [1, p) but
    // NOT in the order-q subgroup the protocol operates in. Ciphertexts and
    // proof elements carrying it must be rejected, not silently processed.
    const mpz_class outside_subgroup = pk.p - 1;

    const Ciphertext ct = shuffler.encrypt(pk, mpz_class(5));
    Ciphertext bad_a = ct;
    bad_a.a = outside_subgroup;

    bool ok = true;

    // Sanity: the honest ciphertext still decrypts (a = g^r is a subgroup
    // member, b carries the message and is only range-checked).
    ok &= check(shuffler.decrypt(pk, key.sk, ct) == mpz_class(5), "honest ciphertext decrypts");

    // isSubgroupElement uses the Jacobi symbol (exact for a validated safe
    // prime, by Euler's criterion). Pin the equivalence independently on
    // this key: every sampled element's accept/reject through decrypt must
    // match the defining x^q == 1 test computed here.
    {
        bool equivalent = true;
        std::vector<mpz_class> samples = {ct.a,         pk.g,         pk.h,    outside_subgroup,
                                          mpz_class(1), mpz_class(2), pk.p - 2};
        for (int k = 0; k < 8; ++k) {
            samples.push_back(BayerGrothShuffle::modExp(pk.g, mpz_class(k + 2), pk.p));
        }
        for (const auto &x : samples) {
            const bool defined =
                (x > 0 && x < pk.p) && BayerGrothShuffle::modExp(x, pk.q, pk.p) == mpz_class(1);
            Ciphertext probe = ct;
            probe.a = x;
            bool rejected = false;
            try {
                (void) shuffler.decrypt(pk, key.sk, probe);
            } catch (const std::invalid_argument &) {
                rejected = true;
            }
            if (defined == rejected) {
                equivalent = false;
                std::cout << "  FAIL detail: x = " << x.get_str() << " defined-subgroup=" << defined
                          << " rejected=" << rejected << std::endl;
            }
        }
        ok &= check(equivalent,
                    "subgroup test agrees with the x^q == 1 definition on sampled elements");
    }

    ok &=
        check(throwsAs<std::invalid_argument>([&] { (void) shuffler.decrypt(pk, key.sk, bad_a); }),
              "decrypt rejects a outside the order-q subgroup");
    ok &= check(throwsAs<std::invalid_argument>(
                    [&] { (void) shuffler.reEncrypt(pk, bad_a, mpz_class(3)); }),
                "reEncrypt rejects a outside the order-q subgroup");

    // shuffle() and verify() must reject the same component in the input.
    std::vector<Ciphertext> input = {ct, shuffler.encrypt(pk, mpz_class(6))};
    std::vector<mpz_class> randomness = {mpz_class(7), mpz_class(11)};
    const std::vector<size_t> permutation = {1, 0};

    std::vector<Ciphertext> bad_input = input;
    bad_input[0].a = outside_subgroup;
    ok &= check(throwsAs<std::invalid_argument>([&] {
                    ShuffleProof proof;
                    (void) shuffler.shuffle(pk, bad_input, randomness, permutation, proof);
                }),
                "shuffle rejects input a outside the order-q subgroup");

    ShuffleProof proof;
    const std::vector<Ciphertext> output =
        shuffler.shuffle(pk, input, randomness, permutation, proof);
    ok &= check(!shuffler.verify(pk, bad_input, output, permutation, proof),
                "verify rejects input a outside the order-q subgroup");

    std::vector<Ciphertext> bad_output = output;
    bad_output[1].a = outside_subgroup;
    ok &= check(!shuffler.verify(pk, input, bad_output, permutation, proof),
                "verify rejects output a outside the order-q subgroup");

    // Proof elements: commitments are powers of g/h, hence subgroup members.
    {
        ShuffleProof tampered = proof;
        tampered.A[0][1] = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects proof A entry outside the order-q subgroup");
    }
    {
        ShuffleProof tampered = proof;
        tampered.B[1][0] = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects proof B entry outside the order-q subgroup");
    }

    // The z responses must lie in [0, q): a value bumped to exactly q is
    // out of range even though it is congruent to 0, and a negative one
    // likewise. These pin the range early-returns in verifyEquations,
    // which a merely +1 tamper never trips.
    {
        ShuffleProof tampered = proof;
        tampered.z1[0] = pk.q;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects z1 outside [0, q) (== q)");
    }
    {
        ShuffleProof tampered = proof;
        tampered.z3[0] = mpz_class(-1);
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects negative z3");
    }
    {
        ShuffleProof tampered = proof;
        tampered.t = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects t outside the order-q subgroup");
    }
    {
        ShuffleProof tampered = proof;
        tampered.u = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects u outside the order-q subgroup");
    }
    {
        ShuffleProof tampered = proof;
        tampered.d = outside_subgroup;
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects d outside the order-q subgroup");
    }

    // Ciphertext b components carry the message's coset, so they are only
    // range-checked: values outside [1, p) must still be rejected.
    {
        std::vector<Ciphertext> bad_b_input = input;
        bad_b_input[0].b = mpz_class(0);
        ok &= check(!shuffler.verify(pk, bad_b_input, output, permutation, proof),
                    "verify rejects input b below [1, p)");
        bad_b_input[0].b = pk.p;
        ok &= check(!shuffler.verify(pk, bad_b_input, output, permutation, proof),
                    "verify rejects input b at p");
    }
    {
        std::vector<Ciphertext> bad_b_output = output;
        bad_b_output[0].b = mpz_class(0);
        ok &= check(!shuffler.verify(pk, input, bad_b_output, permutation, proof),
                    "verify rejects output b below [1, p)");
        bad_b_output[0].b = pk.p;
        ok &= check(!shuffler.verify(pk, input, bad_b_output, permutation, proof),
                    "verify rejects output b at p");
    }

    // D must equal A_ij * B_ij: replacing an entry with another in-subgroup
    // value (so subgroup membership alone passes) must still be rejected by
    // the entrywise binding.
    {
        ShuffleProof tampered = proof;
        tampered.D[0][1] = tampered.A[0][1]; // in-subgroup, but != A[0][1]*B[0][1] (unless B == 1)
        ok &= check(!shuffler.verify(pk, input, output, permutation, tampered),
                    "verify rejects D entry not equal to A_ij * B_ij");
    }

    std::cout << (ok ? "All subgroup-membership tests passed" : "Subgroup-membership tests FAILED")
              << std::endl;
    return ok ? 0 : 1;
}
