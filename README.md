# zk-shuffle

A zero-knowledge shuffle for Block52 poker: ElGamal re-encryption on BabyJubJub (BN254) with a gnark Groth16 proof that each shuffle is a valid permutation. Spike for [block52/poker-vm#2839](https://github.com/block52/poker-vm/issues/2839).

**Status: spike, not for production.** The Groth16 setup used by `Setup` is a local single-party setup (whoever ran it could forge shuffle proofs), scalar multiplication is not constant-time, and nothing here has had outside review.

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

### Trusted setup: ceremony dry run

Groth16 needs a setup whose secret nobody may know. A multi-party ceremony gives that as long as one participant is honest. This is a dry run of one, with gnark's `mpcsetup`: three stand-in participants on the 52-card circuit, every contribution passed along as bytes and checked by a coordinator. The keys that came out prove and verify a full hand.

| | Phase 1 (any circuit this size) | Phase 2 (this circuit) |
|---|---|---|
| File each participant receives and sends | 96 MB | 26 MB |
| Participant's compute | 2 min 8 s | 3.5 s |
| Coordinator checks one contribution | 1.5 s | 0.7 s |
| Coordinator, once, after the last contribution | 2 min 12 s | 3 min 21 s to prepare, 3 min 28 s to extract the keys |

Whole run with three participants: 20 minutes on one desktop. Each extra participant adds about 2 minutes of compute.

- Phase 1 depends only on the circuit's size (up to 2^19 constraints; the circuit has 344,316). A later change to the circuit that stays under that size repeats only phase 2.
- A participant who does not build on the previous contribution is refused (tested).
- This is a dry run in one process. A real ceremony still needs a small command for participants (read a file, contribute, write a file), a public random value fixed after the last contribution (for example a future block hash), and a published transcript.

`ZK_CEREMONY=3 go test -run CeremonyFullDeck -v -timeout 120m` (the value is the number of participants).

## Licence

MIT.
