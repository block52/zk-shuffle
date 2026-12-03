// Package zkshuffle is a spike for the zero-knowledge shuffle (block52/poker-vm#2839).
//
// A deck is a list of ElGamal ciphertexts on BabyJubJub (the twisted Edwards
// curve over BN254's scalar field), encrypted to a joint public key made of the
// shufflers' keys. A shuffle permutes the deck and re-randomises every
// ciphertext; a Groth16 proof shows the output is such a permutation and
// re-encryption of the input, without revealing the permutation or the
// randomness. Version 1 has two shufflers per hand: the player on the dealer
// button, then a validator.
//
// Each shuffler's key carries a proof of possession and each decryption share a
// Chaum-Pedersen proof, both bound to the hand. Verifier.VerifyHand checks a
// whole hand from bytes; it is what the chain and the desktop sidecar call.
//
// Numbers from this spike feed the design record (poker-vm#2840). The Groth16
// setup here is a local, single-party setup: fine for measuring, not for
// production.
package zkshuffle
