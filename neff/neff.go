// Package neff is a spike: the same shuffled, encrypted deck as package
// zkshuffle, with the shuffle proven by Neff's shuffle argument (as implemented
// in go.dedis.ch/kyber) instead of a Groth16 SNARK. It needs no trusted setup
// and proves in tens of milliseconds; its proofs are about 20 KB.
//
// It exists to measure, for block52/poker-vm#2839. It is not reviewed and not
// for production. Three things this package does on top of kyber, each found
// by reading kyber's code:
//
//   - kyber's non-interactive transform (proof.HashProve) hashes the protocol
//     name and the prover's messages, but not the statement. Shuffle and
//     VerifyShuffle put a hash of the whole statement and the hand context in
//     the protocol name, so a proof is bound to one input deck, one output
//     deck, one key and one hand.
//   - kyber's equality-of-logs proof (proof/dleq) leaves the two bases out of
//     its challenge. Share proofs here are a Chaum-Pedersen proof written
//     directly, with everything in the challenge.
//   - kyber decodes any curve point, including ones outside the prime-order
//     subgroup on edwards25519. CheckPoint refuses them.
package neff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/proof"
	"go.dedis.ch/kyber/v4/shuffle"
)

// Suite is a kyber group with the hashing and encoding the proofs need:
// edwards25519.NewBlakeSHA256Ed25519() or p256.NewBlakeSHA256P256().
type Suite = proof.Suite

// Card is one ElGamal ciphertext: X = r·G, Y = M + r·H for joint key H.
type Card struct{ X, Y kyber.Point }

// Deck is an encrypted deck.
type Deck []Card

// NewDeck is the plain deck: card i is the point (i+1)·G, with no randomness.
func NewDeck(s Suite, n int) Deck {
	d := make(Deck, n)
	for i := range d {
		d[i] = Card{X: s.Point().Null(), Y: cardPoint(s, i)}
	}
	return d
}

func cardPoint(s Suite, i int) kyber.Point {
	return s.Point().Mul(s.Scalar().SetInt64(int64(i+1)), nil)
}

// Bytes encodes the deck: X then Y for each card.
func (d Deck) Bytes() []byte {
	var out []byte
	for _, c := range d {
		out = append(out, mustBytes(c.X)...)
		out = append(out, mustBytes(c.Y)...)
	}
	return out
}

func mustBytes(m interface{ MarshalBinary() ([]byte, error) }) []byte {
	b, err := m.MarshalBinary()
	if err != nil {
		panic(err) // kyber points and scalars always encode
	}
	return b
}

func (d Deck) split() (xs, ys []kyber.Point) {
	xs, ys = make([]kyber.Point, len(d)), make([]kyber.Point, len(d))
	for i, c := range d {
		xs[i], ys[i] = c.X, c.Y
	}
	return xs, ys
}

// CheckPoint refuses a point outside the prime-order subgroup. A scalar is
// reduced modulo the group order q, so −1 is the integer q−1 and
// (q−1)·P + P = q·P, which is the identity exactly when P has no small-order
// part. On a prime-order curve it always passes.
func CheckPoint(s Suite, p kyber.Point) error {
	minusOne := s.Scalar().Neg(s.Scalar().One())
	if !s.Point().Add(s.Point().Mul(minusOne, p), p).Equal(s.Point().Null()) {
		return errors.New("neff: point outside the prime-order subgroup")
	}
	return nil
}

// CheckKey is CheckPoint, and refuses the identity.
func CheckKey(s Suite, p kyber.Point) error {
	if p.Equal(s.Point().Null()) {
		return errors.New("neff: key is the identity")
	}
	return CheckPoint(s, p)
}

// JointKey is the sum of the shufflers' keys.
func JointKey(s Suite, keys ...kyber.Point) kyber.Point {
	h := s.Point().Null()
	for _, k := range keys {
		h = s.Point().Add(h, k)
	}
	return h
}

// statement names one shuffle: the hand, the key, the deck before and after.
func statement(ctx []byte, h kyber.Point, in, out Deck) string {
	hash := sha256.New()
	var n [4]byte
	for _, part := range [][]byte{ctx, mustBytes(h), in.Bytes(), out.Bytes()} {
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		hash.Write(n[:])
		hash.Write(part)
	}
	return "block52/neff-shuffle/v1/" + hex.EncodeToString(hash.Sum(nil))
}

// Shuffle permutes and re-randomises a deck under joint key h and proves it.
func Shuffle(s Suite, ctx []byte, h kyber.Point, in Deck) (Deck, []byte, error) {
	xs, ys := in.split()
	xb, yb, prover := shuffle.Shuffle(s, nil, h, xs, ys, s.RandomStream())
	out := make(Deck, len(in))
	for i := range out {
		out[i] = Card{X: xb[i], Y: yb[i]}
	}
	prf, err := proof.HashProve(s, statement(ctx, h, in, out), prover)
	if err != nil {
		return nil, nil, err
	}
	return out, prf, nil
}

// VerifyShuffle checks that out is a shuffle of in under key h, for this hand.
// The caller must already trust in and h (the plain deck or a deck already
// verified; a key already checked).
func VerifyShuffle(s Suite, ctx []byte, h kyber.Point, in, out Deck, prf []byte) (err error) {
	if len(in) != len(out) || len(in) < 2 {
		return errors.New("neff: wrong deck size")
	}
	for i, c := range out {
		if err := CheckPoint(s, c.X); err != nil {
			return fmt.Errorf("position %d: %w", i, err)
		}
		if err := CheckPoint(s, c.Y); err != nil {
			return fmt.Errorf("position %d: %w", i, err)
		}
	}
	// kyber's verifier panics on some malformed proofs.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("neff: malformed proof: %v", r)
		}
	}()
	xs, ys := in.split()
	xb, yb := out.split()
	return proof.HashVerify(s, statement(ctx, h, in, out), shuffle.Verifier(s, nil, h, xs, ys, xb, yb), prf)
}

// Permute reorders a deck by a public seed (the hand's start block hash). It
// is applied by the chain after the last shuffle, so a lone shuffler cannot
// choose the order of the cards. It needs no proof: anyone can recompute it.
func Permute(d Deck, seed []byte) Deck {
	out := append(Deck(nil), d...)
	var counter uint64
	next := func(bound uint64) uint64 {
		// Rejection sampling, so every index is equally likely.
		limit := ^uint64(0) - ^uint64(0)%bound
		for {
			var c [8]byte
			binary.BigEndian.PutUint64(c[:], counter)
			counter++
			sum := sha256.Sum256(append(append([]byte("block52/permute/v1"), seed...), c[:]...))
			if v := binary.BigEndian.Uint64(sum[:8]); v < limit {
				return v % bound
			}
		}
	}
	for i := len(out) - 1; i > 0; i-- {
		j := next(uint64(i + 1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Share is one shuffler's part of opening a card: D = x·X, with a proof that
// the same x is behind the shuffler's public key.
type Share struct {
	D    kyber.Point
	C, Z kyber.Scalar
}

// Bytes encodes the share: D, C, Z.
func (sh Share) Bytes() []byte {
	return append(append(mustBytes(sh.D), mustBytes(sh.C)...), mustBytes(sh.Z)...)
}

func shareChallenge(s Suite, ctx []byte, position int, card Card, pub, d, a1, a2 kyber.Point) kyber.Scalar {
	hash := sha256.New()
	hash.Write([]byte("block52/neff-share/v1"))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(ctx)))
	hash.Write(n[:])
	hash.Write(ctx)
	binary.BigEndian.PutUint32(n[:], uint32(position))
	hash.Write(n[:])
	for _, p := range []kyber.Point{s.Point().Base(), card.X, card.Y, pub, d, a1, a2} {
		hash.Write(mustBytes(p))
	}
	return s.Scalar().Pick(s.XOF(hash.Sum(nil)))
}

// ProveShare makes a shuffler's share for one position.
func ProveShare(s Suite, ctx []byte, position int, card Card, secret kyber.Scalar) Share {
	pub := s.Point().Mul(secret, nil)
	d := s.Point().Mul(secret, card.X)
	w := s.Scalar().Pick(s.RandomStream())
	a1 := s.Point().Mul(w, nil)
	a2 := s.Point().Mul(w, card.X)
	c := shareChallenge(s, ctx, position, card, pub, d, a1, a2)
	z := s.Scalar().Add(w, s.Scalar().Mul(c, secret))
	return Share{D: d, C: c, Z: z}
}

// VerifyShare checks a share against the shuffler's key.
func VerifyShare(s Suite, ctx []byte, position int, card Card, pub kyber.Point, sh Share) error {
	if sh.D == nil || sh.C == nil || sh.Z == nil {
		return errors.New("neff: incomplete share")
	}
	if err := CheckPoint(s, sh.D); err != nil {
		return err
	}
	// a1 = z·G − c·pub, a2 = z·X − c·D
	a1 := s.Point().Sub(s.Point().Mul(sh.Z, nil), s.Point().Mul(sh.C, pub))
	a2 := s.Point().Sub(s.Point().Mul(sh.Z, card.X), s.Point().Mul(sh.C, sh.D))
	if !shareChallenge(s, ctx, position, card, pub, sh.D, a1, a2).Equal(sh.C) {
		return errors.New("neff: share proof does not verify")
	}
	return nil
}

// Open combines every shuffler's share and returns the card's index.
func Open(s Suite, card Card, shares []kyber.Point, deckSize int) (int, error) {
	m := card.Y.Clone()
	for _, d := range shares {
		m = s.Point().Sub(m, d)
	}
	for i := 0; i < deckSize; i++ {
		if m.Equal(cardPoint(s, i)) {
			return i, nil
		}
	}
	return 0, errors.New("neff: shares do not open a card")
}
