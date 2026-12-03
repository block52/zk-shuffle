# zk-shuffle

A zero-knowledge shuffle for Block52 poker: ElGamal re-encryption on BabyJubJub (BN254) with a gnark Groth16 proof that each shuffle is a valid permutation. Spike for [block52/poker-vm#2839](https://github.com/block52/poker-vm/issues/2839).

**Status: spike, not for production.** The Groth16 setup here is a local single-party setup, the verifier does not yet check that received points are on the curve and in the subgroup, and there are no proofs for reveals (decryption shares).

## How it works

- A deck is a list of ElGamal ciphertexts encrypted to a joint public key.
- Version 1 has two shufflers per hand: the player on the dealer button, then a validator. Each permutes the deck, re-randomises every ciphertext and proves it.
- A card is opened with both shufflers' decryption shares. One share alone opens nothing.

```go
keys, _ := zkshuffle.Setup(52)                 // once per deck size
player, _ := zkshuffle.NewKeyPair()
validator, _ := zkshuffle.NewKeyPair()
pk := zkshuffle.JointKey(player.Public, validator.Public)

deck := zkshuffle.NewDeck(52)
step, _ := keys.Shuffle(pk, deck)              // prove
err := keys.Verify(pk, deck, step)             // verify
```

## Measured (52 cards, native Go, i9-10900KF)

| | |
|---|---|
| Constraints | 344,316 |
| Prove | 0.65 s on all threads, 1.4 s on 4, 4.8 s on 1 |
| Verify | 2.1 ms |
| Proof | 388 bytes |
| Verifying key / proving key | 27.7 KB / 100 MB |
| Memory | about 800 MB |

Run the numbers yourself: `ZK_N=52 go test -run FullDeck -v` and `ZK_SIZES=52 go test -run Sizes -v`.

## Licence

MIT.
