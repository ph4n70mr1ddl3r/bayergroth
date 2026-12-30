# Bayer-Groth 2012 Shuffle Protocol

A C++17 implementation of the Bayer-Groth shuffle ([Bayer & Groth, EUROCRYPT
2012](https://eprint.iacr.org/2012/064)): a proof that a list of ElGamal
ciphertexts is a re-encrypted permutation of another list under a
verifier-claimed permutation (see *Limitations* below for how this differs
from the paper's fully permutation-hiding protocol). Project/package name:
`BayerGrothShuffle`; C++ namespaces: `BayerGroth` (shuffle primitives) and
`CardShuffle` (two-player card protocol); CMake target:
`BayerGroth::bg12_core`.

## Overview

- **Shuffle proof**: `shuffle()` produces a proof that the output is a
  re-encrypted permutation of the input; `verify()` checks it against an
  explicit permutation claim supplied by the verifier.
- **The permutation is not part of the proof.** The proof carries only the
  commitment matrices (`A`, `B`, `D`), the challenge-response values
  (`z1`..`z10`, `t`, `u`, `d`), and nothing about the permutation. The
  verifier passes the permutation it wants checked to `verify()`; because
  that claim is a verifier input, this check does not hide the permutation
  from a verifier that learns the claim (see *Limitations*).
- **Two-player demo**: `apps/main.cpp` and `src/card_shuffle_protocol.{h,cpp}`
  implement a joint-key card shuffle. Both players shuffle with proofs, each
  verifies the other, and cards are revealed only by combining decryption
  shares (`a^sk1` and `a^sk2`) — neither player alone can decrypt a card.
  (Verifying a round needs its permutation claim, which is therefore disclosed
  to the verifying player; see *Limitations*.)
- **Fiat-Shamir challenge**: SHA-512 over a domain-separated, length-framed
  transcript of the public key, commitments, permutation claim, and both
  ciphertext lists, reduced modulo `q`.

## Security properties and limitations

Provided:

- Shuffle correctness: a verified proof shows the output is a re-encrypted
  permutation of the input under the claimed permutation.
- Public verifiability: anyone with the public key and the permutation claim
  can verify.
- Binding: tampering with commitments, responses, ciphertexts, or the
  permutation claim is rejected (covered by the test suite).

Limitations — read before relying on this:

- **Educational/research code, not audited and not for production use.**
- The proof as implemented is a *verifier-supplied permutation* check: it
  shows the output matches the claimed permutation, and the verifier must be
  given that claim to run `verify()`. It is therefore not permutation-hiding
  and is not a drop-in replacement for the paper's fully permutation-hiding
  public-coin protocol. In the two-player demo each player verifies the
  other's round using that round's permutation, so a player who receives the
  other's claim can combine it with their own permutation to reconstruct the
  deck order; what the demo still protects is that no card can be decrypted
  without both players' shares.
- The proof is not zero-knowledge either: the responses let a verifier
  recover the shuffle's re-encryption exponents. For output position `i`,
  `input_rand = z2[permutation[i]] - z5[permutation[i]]` (mod `q`) is the
  input-side exponent and `z1[i] - challenge * input_rand` (mod `q`) is the
  output-side exponent; `z3`/`z4` also expose commitment exponents. Treat it
  as a correctness/binding check for a claimed permutation, not as a private
  shuffle argument.
- Randomness comes from OpenSSL `RAND_bytes` (with a `/dev/urandom`
  fallback). Permutations go through `generatePermutation(n, rng)` with a
  caller-supplied `std::mt19937_64`: in the card protocol the permutation
  must stay unpredictable, so the protocol reseeds that RNG from the CSPRNG
  immediately before every shuffle — a long-lived MT19937 state is
  predictable from its output, and determinism/recordability is only a
  feature for non-secret permutations.
- Modular helpers normalize into `[0, mod)`; `modAdd`/`modSub`/`modMul`
  return `0` for a non-positive modulus instead of trapping; `modExp` returns
  `0` for a negative exponent or a modulus `≤ 1` instead of trapping, while
  `modInv` throws `std::invalid_argument` for a zero argument, `modDiv`
  throws it for a zero divisor, and both throw `std::invalid_argument` for a
  non-positive modulus and `std::runtime_error` when no inverse exists.
- In the two-player demo, both players run in one process, so the protocol
  state and permutations are shared memory. A real deployment must split the
  players across processes and exchange only ciphertexts, proofs, the
  permutation claims needed by `verify()`, and decryption shares (noting the
  disclosure consequence above). Within the demo's state machine, reveal is
  gated on a successful final verification (`player1Verify()`), but that
  gate is local bookkeeping, not a substitute for the split-process boundary.
- Randomness values passed explicitly to `reEncrypt`/`shuffle` are *not*
  checked for reuse — identical values are the caller's responsibility.
  (`encrypt` takes no randomness parameter: it always draws fresh randomness
  internally. In `shuffle`, the supplied `randomness` vector covers only the
  per-input re-encryption exponents; the per-output re-encryption exponents
  and commitment exponents are still drawn fresh from the CSPRNG, so the
  shuffle output and proof vary between calls regardless of that vector.
  Explicit vectors are for tests and for controlling the input-side
  re-encryption exponents.)
- Group elements presented to the API are validated for membership in the
  order-`q` subgroup (`x^q == 1 mod p`): ciphertext `a` components,
  commitments `A`/`B`/`D`, and `t`/`u`/`d`. Ciphertext `b` components are
  only range-checked (`[1, p)`), because `b = m·h^r` inherits the message's
  coset and messages are not subgroup-restricted. `D` entries are bound to
  `A·B` entrywise, so they carry no prover-free choice. Public keys are
  also rejected when the bit length of `p` lies outside the inclusive range
  `[256, 16384]`: the lower bound mirrors the constructor minimum for
  generated keys (preventing a toy group with a trivial discrete logarithm
  from being substituted for a generated key), and the upper bound keeps
  validation cost bounded against adversarial keys. A structurally valid
  key with `p` in that range is accepted by any instance regardless of its
  `securityParam` (which only sizes generated keys); honestly generated
  keys (256..4096 bits) are unaffected.
- Exponentiations use GMP `mpz_powm`, which is not constant-time; the
  constant-time helpers cover comparisons only (`constantTimeEquals(mpz,
  mpz)` and `constantTimeEquals(unsigned char*, size_t, unsigned char*,
  size_t)`; both are noexcept and never throw: the mpz overload fails
  closed on allocation failure, and the buffer overload fails closed on
  null buffers with nonzero length). They are used where a comparison
  outcome could leak a secret (e.g. `g^sk == h` at reveal); public-value
  checks (`verify()`, key-compatibility parameter checks) use plain
  equality. Do not expose secret-key exponentiations to a timing oracle.
- `BayerGrothShuffle` instances memoize the last validated public key, so an
  instance is not thread-safe for concurrent validation. `shuffle` is
  additionally not thread-safe on a single instance if the same
  `ShuffleProof` object is passed concurrently from two threads (the final
  proof assignment races). Each thread should use its own
  `BayerGrothShuffle` instance and proof object.

## Building

Prerequisites: CMake 3.18+, a C++17 compiler, OpenSSL (libcrypto headers),
and GMP 6.2.1 or newer (including the C++ bindings, `gmpxx`; the source
requires `mpz_limbs_write()` and direct `__mpz_struct` access for full-limb
wiping). POSIX (Linux/macOS) only: the `RAND_bytes` fallback in
`crypto_utils.cpp` reads `/dev/urandom`, so there is no Windows path.
pkg-config is used when available to locate GMP (and reports via a `STATUS`
message when it falls back to `find_library`).
Run clang-format 18 locally to match CI (newer majors may reformat
differently; see `.clang-format`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)
./build/apps/bg12_card_shuffle
```

Use an out-of-source build directory (`-B build`) so build artifacts never
land in the source tree. (Run `ctest` from the build directory, or use
`ctest --test-dir build` with CMake 3.20+; the project itself requires only
CMake 3.18.)

### Using it as a library

Install (current release 1.0.0; consuming requires CMake 3.18+), then
consume via CMake:

```bash
cmake --install build
```

```cmake
find_package(BayerGrothShuffle 1.0 REQUIRED)  # SameMajorVersion compatibility
target_link_libraries(my_app PRIVATE BayerGroth::bg12_core)
```

Only `bayer_groth_shuffle.h` (namespace `BayerGroth`) and
`card_shuffle_protocol.h` (namespace `CardShuffle`) are installed as public
headers; `crypto_utils.h` is an internal detail (global-namespace helpers)
and is not shipped.

## Usage

```cpp
#include "bayer_groth_shuffle.h"

using namespace BayerGroth;

BayerGrothShuffle shuffler(256);              // security parameter in bits
KeyPair key = shuffler.generateKeyPair();

std::vector<Ciphertext> input = {shuffler.encrypt(key.pk, mpz_class(42))};
std::vector<mpz_class> randomness = {shuffler.generateRandomNumber(key.pk.q)};
std::vector<size_t> permutation = {0};

ShuffleProof proof;
auto output = shuffler.shuffle(key.pk, input, randomness, permutation, proof);

// The verifier states which permutation it is checking; the proof itself
// does not contain it.
bool ok = shuffler.verify(key.pk, input, output, permutation, proof);
```

## API

`BayerGrothShuffle(securityParam = 256)` — security parameter in bits,
256..4096. All internal randomness is drawn from the OS CSPRNG via
`getSecureRandom()`; `BayerGrothShuffle` has no seedable member RNG to
misuse (the card protocol's per-player `mt19937_64` is reseeded from the
CSPRNG immediately before every shuffle; the GMP randstate used for the
public prime search is seeded once from 64 CSPRNG bytes).
`generateKeyPair()` produces a safe prime `p = 2q + 1` of exactly
`securityParam` bits (`q` has `securityParam - 1` bits); the generator
satisfies `g = e² mod p` for a uniform `e ∈ [2, q+1]`, so it always lies in
the order-`q` subgroup. Externally supplied public keys whose `p` has a
bit length outside the inclusive range `[256, 16384]` are rejected by the
key-validating entry points (`encrypt`/`decrypt`/`reEncrypt`/`shuffle`
throw, `verify` returns false). A structurally valid key with `p` inside
that range is accepted regardless of the instance's `securityParam` (which
only sizes generated keys). (`computeChallenge` is the exception: it is a
raw transcript hash that deliberately performs no key-size validation, only
`q > 1` — see its API note below.)

- `generateKeyPair()` → `KeyPair` (safe prime `p = 2q+1`, generator `g`,
  `h = g^sk`; returned by value — `KeyPair` is move-only, so callers move
  it into place rather than copying)
- `encrypt(pk, message)` — message domain `[1, p)`; `decrypt(pk, sk, ct)`
  (sk domain `[1, q)`; `sk == 1` is in-domain as an operand but is never
  the matching key for an accepted `pk`, because `h == g` keys are
  rejected and `generateKeyPair()` never draws `sk == 1`);
  `reEncrypt(pk, ct, r)` — `r` domain `[0, q)`. All throw
  `std::invalid_argument` outside their domains. All key-taking entry
  points accept any valid externally supplied key; `securityParam` only
  sizes keys this instance generates.
- `shuffle(pk, input, randomness, permutation, proof)` → output ciphertexts;
  `randomness` entries take values in `[0, q)`, every input `a` component
  must be in the order-`q` subgroup (input `b` components only need
  `[1, p)`), `permutation` must be a bijection of `[0, n)`, and
  `1 ≤ n ≤ 1000`; any violation throws `std::invalid_argument` (`verify()`
  instead returns `false` for empty/oversized or malformed inputs, mirroring
  the cap). Fills `proof` (which does not contain the permutation) on success
  and leaves `proof` unchanged if the call throws.
- `verify(pk, input, output, permutation, proof)` → `bool`
- `computeChallenge(pk, input, output, permutation, proof)` → Fiat-Shamir
  challenge. Raw transcript hash: requires only `q > 1` and performs no key,
  shape, range, or subgroup validation (so tests can drive it with toy keys
  and ragged or out-of-range proofs); `verify()` validates the key and every
  shape/range check before calling it internally. Also used by tests that
  forge proofs from scratch.
- `generateRandomNumber(limit)` → uniform draw from `[0, limit)` (the same
  CSPRNG draw as the static `getSecureRandom(limit)`, as an instance
  method; throws `std::invalid_argument` for `limit ≤ 0`, `limit == 1`
  returns 0)
- Static helpers: `modExp`, `modAdd`, `modSub`, `modMul`, `modInv`, `modDiv`,
  `getSecureRandom(limit)`, `generatePermutation(n, rng)` (empty for
  `n == 0`, throws `std::invalid_argument` when `n` exceeds `INT_MAX`;
  callers drawing *secret* permutations must seed `rng` from a CSPRNG
  immediately before use; fixed seeds are fine only for non-secret
  permutations),
  `constantTimeEquals(mpz, mpz)` and
  `constantTimeEquals(unsigned char*, size_t, unsigned char*, size_t)`
  (both are noexcept and never throw; the mpz overload fails closed on
  allocation failure, and the buffer overload fails closed on null buffers
  with nonzero length; used for secret-derived comparisons such as
  `g^sk == h` at reveal — public-value checks in `verify()` use plain
  equality)
- Free helpers: `estimateProofSize(proof)`, `estimateCiphertextSize(ct)`
  (sums of the byte lengths of the components' magnitudes; zero components
  contribute 0 bytes)

`PublicKey { g, h, q, p }`, `KeyPair { pk, sk }` (move-only; secret keys are
securely cleared on destruction and on move, so a moved-from `KeyPair` never
retains a copy of `sk`),
`Ciphertext { a, b }`, `ShuffleProof { A, B, D, z1..z10, t, u, d }`.

`CardShuffle::TwoPlayerCardShuffle` is neither copyable nor movable (key
pairs and RNG state stay owned in place).

Two-player protocol (`CardShuffle::TwoPlayerCardShuffle(securityParam = 256)`,
forwarded to the internal shuffler) state machine:
`initializePlayers(name1, name2)` (mandatory step 0 — `setupDeck()` throws
`std::runtime_error` if players are not initialized) → `setupDeck()` →
`player1Shuffle()` → `player2VerifyAndShuffle()` → `player1Verify()`
(re-callable; requires player 2's round to be the latest) →
`cooperativeReveal(position, card)` (reveals one position, returning `bool`)
/ `revealAllCards()` (reveals all positions in order, stopping at the first
failure; returns `bool`: true iff every position was revealed).
Revealing is refused until `player1Verify()` has succeeded for the current
deck state; any new shuffle, a fresh `setupDeck()`, or re-initializing the
players re-locks it.
Once player 2 has shuffled, `player1Shuffle()` also refuses to start another
round until `player1Verify()` has verified player 2's latest round, so an
unverified player-2 deck cannot be laundered through a later proven shuffle.
`setupDeck()` may be called again at any point after initialization to deal a
fresh deck under the same keys (this resets the shuffle history and re-locks
reveal); `initializePlayers()` may likewise be called again, replacing both
key pairs and dropping the deck and its history. Out-of-order calls are
rejected: `setupDeck()` before initialization and `player1Shuffle()` before
initialization / on an unverified or out-of-turn deck throw
`std::runtime_error`, while the verify/reveal calls return `false`.

## File structure

```
bayergroth/
├── LICENSE                         # MIT license
├── .clang-format                   # pinned to clang-format 18 (see ci.yml)
├── .gitignore
├── CMakeLists.txt                  # root build, package config, install
├── cmake/
│   ├── BayerGrothShuffleConfig.cmake.in # package config template
│   └── BayerGrothGmp.cmake         # shared GMP resolution (build + package)
├── src/
│   ├── CMakeLists.txt              # bg12_core library
│   ├── bayer_groth_shuffle.{h,cpp} # protocol: keys, shuffle, verify
│   ├── card_shuffle_protocol.{h,cpp} # two-player card protocol
│   └── crypto_utils.{h,cpp}        # CSPRNG bytes, secure clearing
├── apps/
│   ├── CMakeLists.txt
│   └── main.cpp                    # bg12_card_shuffle demo driver
├── tests/
│   ├── CMakeLists.txt              # test targets + install-prefix guard test
│   ├── test_support.h              # shared check()/throwsAs() helpers for tests
│   ├── test_*.cpp                  # regression/security tests
│   └── test_install_prefix_guard.cmake # CMake configure/install-manifest regression test
└── .github/workflows/ci.yml        # format, build/test, package, sanitizer jobs
```

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every push and pull
request (pinned runner `ubuntu-24.04` and actions pinned by SHA): a
clang-format check (pinned `clang-format-18`, covering every source file
under `src/`, `apps/`, and `tests/` by construction), Release builds with
the full CTest suite and the demo app under both GCC and clang++ (the GCC
job enables `BG12_WARNINGS_AS_ERRORS`, so a new compiler warning fails
that job), a package job that installs the library and builds/runs a
versioned `find_package(BayerGrothShuffle 1.0)` consumer including both
installed headers (pkg-config disabled, exercising the GMP fallback path),
a library-only shared build (`BUILD_TESTING=OFF`, `BUILD_SHARED_LIBS=ON`),
and a Debug build under AddressSanitizer and UndefinedBehaviorSanitizer
running the suite.

## References

- Bayer, S., & Groth, J. (2012). *Efficient Zero-Knowledge Argument for the
  Correctness of a Shuffle.* EUROCRYPT 2012.
- ElGamal, T. (1985). *A Public Key Cryptosystem and a Signature Scheme Based
  on Discrete Logarithms.* IEEE Transactions on Information Theory.

## License

MIT — see [LICENSE](LICENSE).
