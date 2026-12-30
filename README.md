# zk-shuffle

A zero-knowledge shuffle for Block52 poker: ElGamal re-encryption on BabyJubJub (BN254) with a gnark Groth16 proof that each shuffle is a valid permutation. Spike for [block52/poker-vm#2839](https://github.com/block52/poker-vm/issues/2839).

**Status: spike, not for production.** The Groth16 setup here is a local single-party setup (whoever ran it could forge shuffle proofs), scalar multiplication is not constant-time, and nothing here has had outside review.

## How it works

- A deck is a list of ElGamal ciphertexts encrypted to a joint public key.
- Version 1 has two shufflers per hand: the player on the dealer button, then a validator. Each publishes a fresh key for the hand with a proof that they hold its secret, so neither can pick a key that cancels the other's.
- Each shuffler permutes the deck, re-randomises every ciphertext and proves it (Groth16).
- A card is opened with both shufflers' decryption shares. Each share carries a proof (Chaum-Pedersen) that it was made with that shuffler's key. One share alone opens nothing.
- Key and share proofs are bound to the hand (chain, table, hand number), so they cannot be replayed in another hand.

```go
keys, _ := zkshuffle.Setup(52)                    // once per deck size
ctx := []byte("pokerchain/<table>/<hand>")

player, _ := zkshuffle.NewKeyPair()
validator, _ := zkshuffle.NewKeyPair()
k1, _ := zkshuffle.ProveKey(ctx, player)
k2, _ := zkshuffle.ProveKey(ctx, validator)
pk, _ := zkshuffle.VerifiedJointKey(ctx, []zkshuffle.SignedKey{k1, k2})

s1, _ := keys.Shuffle(pk, zkshuffle.NewDeck(52))  // button player
s2, _ := keys.Shuffle(pk, s1.Out)                 // validator

a, _ := zkshuffle.ProveShare(ctx, 0, s2.Out[0], player)
b, _ := zkshuffle.ProveShare(ctx, 0, s2.Out[0], validator)
```

## Checking a hand

Checking needs only the verifying key (14 KB), not the 100 MB proving key. `Hand` holds the keys, the shuffles and the reveals; `VerifyHand` checks all of it and says which step failed.

```go
v, _ := zkshuffle.ReadVerifier(vkFile)            // trusted: ships with the software
hand, _ := zkshuffle.UnmarshalHand(bytesFromChain)
opened, err := v.VerifyHand(hand)                 // []Opened{Position, Card}

var step *zkshuffle.StepError
if errors.As(err, &step) {
	// step.Stage is "keys", "shuffle" or "reveal"; step.Index says which one
}
```

The verifier refuses points that are off the curve or outside the prime-order subgroup (BabyJubJub has cofactor 8), non-canonical encodings, trailing bytes, and proofs whose length does not match their contents. It reads no clock, randomness or map order, so every node gets the same answer.

## Checking a hand as it happens

A chain cannot wait for the whole hand. `Session` checks one message at a time and is what a chain keeps in state while a hand runs. Each call verifies and advances the session, or returns an error and changes nothing.

```go
s, _ := zkshuffle.NewSession(ctx, 52, 2)          // 2 shufflers: slot 0 the player, slot 1 the validator
_ = s.AddKey(0, k1)                               // keys in any order
_ = s.AddKey(1, k2)
_ = s.AddShuffle(v, 0, s1)                        // shuffles in slot order
_ = s.AddShuffle(v, 1, s2)                        // s.Ready() is now true
card, opened, _ := s.AddShare(0, 12, a)           // opened is true once every slot has sent its share
stored, _ := s.MarshalBinary()                    // between transactions
```

A session fed a hand's messages opens the same cards as `VerifyHand`. It knows nothing about clocks, seats or who owns a slot: the caller decides when a slot has stalled and starts a new session, with a new context, for the next attempt.

## How long players wait: `cmd/zkpoc`

`go run ./cmd/zkpoc` plays real hands (6 players, 2 shuffles, real proofs, checked through a `Session`) against a simulated chain, and reports how long players wait for cards. With 5.4 s blocks and 15 s betting rounds, on an i9-10900KF:

| | Hole cards | Board cards | Whole hand | Against today |
|---|---|---|---|---|
| Today (trusted dealer) | 0.1 s | 0.1 s | 64.8 s | |
| Shuffle when the hand starts | 21.7 s | 5.5 s | 108.0 s | +43.2 s |
| Deck shuffled one hand ahead | 5.5 s | 5.5 s | 91.8 s | +27.0 s |
| One hand ahead, shares also sent direct to players | 0.2 s | 0.2 s | 70.2 s | +5.4 s |

"Hole cards" is hand start to cards on screen; "board cards" is betting round closed to cards on screen. The wait is set by blocks, not by proving. Two things remove almost all of it: shuffling the next hand's deck during the current one, and sending each share straight to the players as well as to the chain (a share carries its own proof, so a player can check and open a card without waiting for the block). The last row assumes a player's next action lands in the same block as the shares it follows, after them; otherwise that betting round takes one more block. The chain is simulated, so these are not measurements of pokerchain.
## Without a trusted setup: `neff/` and `cmd/sweetspot`

Package `neff` is the same encrypted deck with the shuffle proven by Neff's shuffle argument, from [kyber](https://github.com/dedis/kyber), instead of a SNARK. It needs no ceremony. It is a spike for measuring, not reviewed.

| 52 cards, one thread | Groth16 (this repo's root package) | Neff argument, edwards25519 | Neff argument, P-256 |
|---|---|---|---|
| Trusted setup | Ceremony | None | None |
| Prove a shuffle | 4.8 s (0.65 s on all threads) | 52 ms | 18 ms |
| Check a shuffle | about 9 ms | 76 ms | 33 ms |
| Shuffle on the wire | 3.5 KB | 22.8 KB | 41.4 KB |

Three things `neff` adds on top of kyber, each found by reading kyber's code:

- **The proof is bound to its statement.** kyber's non-interactive transform hashes the protocol name and the prover's messages but not the decks or the key. `neff` puts a hash of the hand, the key and both decks in the protocol name.
- **Share proofs are written directly.** kyber's equality-of-logs proof leaves the two bases out of its challenge.
- **Points outside the prime-order subgroup are refused.** kyber decodes them on edwards25519.

kyber's own README says the library needs an independent security review before use in security-critical applications. So does this.

### The chain's side: `neff.Session`

`neff` is its own Go module (`github.com/block52/zk-shuffle/neff`, Go 1.25, one dependency: kyber), so a chain can import it without the SNARK library.

Neff is the proof chosen for the first version (block52/poker-vm#2839, 2026-12-31). `neff.Session` is what a chain keeps in state for one hand. Each message is applied with one call, which either verifies and advances the session or returns an error and changes nothing.

```go
s, _ := neff.NewSession(ctx, 52, 1)        // one shuffler: the validator
key, _ := neff.DecodeKey(keyBytes)
err := s.AddKey(0, key)                     // checks the proof of possession
step, _ := neff.DecodeStep(shuffleBytes)
err = s.AddShuffle(0, step)                 // checks the shuffle proof
err = s.Seal(startBlockHash)                // the chain reorders the deck
share, _ := neff.DecodeShare(shareBytes)
card, opened, err := s.AddShare(0, position, share)
state, _ := s.MarshalBinary()               // store between transactions
```

- **`Seal`** reorders the proven deck by a public seed the shufflers could not know when they shuffled, so a lone shuffler does not choose the deal. Shares are refused before it.
- **Keys carry a proof of possession**, bound to the hand, so a later shuffler cannot pick a key that cancels an earlier one.
- **Decoders are strict.** A point must be the one canonical encoding of a point in the prime-order subgroup; a scalar must be reduced; a shuffle must have exactly the length an honest one has.

Sizes on the wire (edwards25519): key 96 bytes, share 96 bytes, shuffle of 52 cards 23,394 bytes.

Fuzz targets: `FuzzShuffleMessage` (a changed shuffle never verifies) and `FuzzUnmarshalSession`.

### In a browser

`cmd/neffbench` builds for WebAssembly. Run under Node 22 (the same engine as Chrome) on the desktop above:

| 52 cards | Native Go | WebAssembly |
|---|---|---|
| Prove a shuffle | 51 ms | 123 ms |
| Check a shuffle | 79 ms | 157 ms |
| Make a share | 0.4 ms | 0.9 ms |
| Check a share | 0.6 ms | 1.2 ms |

So a browser tab could shuffle, which the Groth16 prover (25.7 s) rules out. The WebAssembly file is 3.8 MB. Not measured: a real browser tab, or a phone.

`go run ./cmd/sweetspot` asks how far dealing can move towards "nobody can read the deck" before the game slows or the chain fills. It plays a real hand at each level, then a run of hands against a simulated chain (6 players, 5.4 s blocks, 15 s betting rounds, half the hands ending before the flop):

| Who shuffles | Who can read face-down cards | Chain data per hand | Chain check per hand | Average hand, shares also sent direct | Can stall a hand |
|---|---|---|---|---|---|
| Today | Any node | | | 34.0 s | |
| The validator | The dealing validator | 25.4 KB | 82 ms | 35.6 s (+1.6) | 1 party |
| The validator and one player | Nobody, unless those two collude | 50.8 KB | 163 ms | 35.6 s (+1.6) | 2 parties |
| The validator and every player | Nobody, unless all of them collude | 177.6 KB | 573 ms | 35.6 s (+1.6) | 7 parties |

The wait is the same at every level, because decks are shuffled ahead and shares are sent to players directly as well as to the chain; without the direct shares every level costs +13.0 s a hand. What grows with each level is chain data, checking time and the number of parties who can hold up a hand. With a lone validator shuffling, the chain reorders the deck by the start block's hash (`neff.Permute`), so the validator cannot choose the order.

## Measured (52 cards, native Go, i9-10900KF)

| | |
|---|---|
| Constraints | 344,316 |
| Prove | 0.65 s on all threads, 1.4 s on 4, 4.8 s on 1 |
| Verify one shuffle | 2.1 ms |
| Proof | 388 bytes raw, 196 compressed |
| One shuffle on the wire (deck + proof) | 3,530 bytes |
| One share on the wire | 96 bytes |
| Verifying key / proving key | 27.7 KB raw, 13.9 KB compressed / 100 MB |
| Memory (proving) | about 800 MB |
| A whole hand, 2 shuffles + 23 opened cards | 11.7 KB; 18 ms to decode and validate, 27 ms to verify |

Run the numbers yourself: `ZK_N=52 go test -run FullDeck -v` and `ZK_SIZES=52 go test -run Sizes -v`. Fuzz the decoder: `go test -run xxx -fuzz FuzzUnmarshalHand`.

### Groth16 against PLONK (same circuit, same machine)

| | Groth16 | PLONK (KZG) |
|---|---|---|
| Constraints | 344,316 | 713,354 |
| Prove, all threads / 4 / 2 | 0.65 s / 1.4 s / 2.5 s | 9.0 s / 18 s / 34 s |
| Verify | 2.1 ms | 1.2 ms |
| Proof, compressed | 196 bytes | 584 bytes |
| Proving key | 100 MB | 64 MB |
| Memory (proving) | about 800 MB | about 3.1 GB |
| Setup | a ceremony for this circuit | any public KZG ceremony |

`ZK_PLONK=52 go test -run PlonkCompare -v -timeout 60m`

### Where a shuffle can be proven

Same circuit and keys, 52 cards, Groth16. The CPU is the same i9-10900KF in every row.

| | Prove one shuffle | Memory | Notes |
|---|---|---|---|
| Desktop, all 20 threads | 0.65 s | about 800 MB | |
| 2 CPUs, 4 GB (container) | 3.0 s | about 810 MB | the shape of a small validator machine; a cloud vCPU is slower per core |
| Browser tab (Chrome, WebAssembly) | 25.7 s | 511 MB | one thread; Go's WebAssembly has no threads |

The browser has to download 131 MB before it can prove: the prover (16 MB of WebAssembly), the proving key (105 MB) and the compiled circuit (9.6 MB). Loading them takes about 1 s once downloaded.

Checking is cheap everywhere: a whole hand (2 shuffles + 23 opened cards) takes 45 ms on 2 CPUs, and one shuffle takes 64 ms in the browser.

```
bench/twocore.sh                                  # the 2-CPU row (needs Docker)
bench/build.sh && (cd bench && npm install && node run.js 3)   # the browser row (needs Chrome)
```

## Licence

MIT.
