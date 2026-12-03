package zkshuffle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

// Wire formats. Points are 32-byte compressed BabyJubJub points, scalars are
// 32 bytes big-endian, counts and lengths are big-endian. Every decoder
// validates what it reads (on the curve, in the subgroup, canonical, nothing
// left over), so decoded values are safe to verify with.

// maxCards bounds decoders so a hostile length cannot make them allocate.
const maxCards = 1 << 10

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b) < n {
		r.err = io.ErrUnexpectedEOF
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}

func (r *reader) u32() int {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint32(b))
}

func (r *reader) point() (p Point) {
	if b := r.take(pointSize); b != nil {
		p, r.err = decodePoint(b)
	}
	return p
}

func (r *reader) done() error {
	if r.err == nil && len(r.b) != 0 {
		r.err = errors.New("zkshuffle: trailing bytes")
	}
	return r.err
}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
func u32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

// MarshalBinary encodes a deck: 64 bytes a card (C1, C2).
func (d Deck) MarshalBinary() ([]byte, error) {
	out := make([]byte, 0, len(d)*2*pointSize)
	for i := range d {
		out = append(out, encodePoint(&d[i].C1)...)
		out = append(out, encodePoint(&d[i].C2)...)
	}
	return out, nil
}

func (r *reader) deck(n int) Deck {
	if r.err != nil {
		return nil
	}
	if n > maxCards {
		r.err = fmt.Errorf("zkshuffle: deck of %d cards is too large", n)
		return nil
	}
	d := make(Deck, n)
	for i := range d {
		d[i].C1 = r.point()
		d[i].C2 = r.point()
		if r.err != nil {
			r.err = fmt.Errorf("position %d: %w", i, r.err)
			return nil
		}
	}
	return d
}

// UnmarshalDeck decodes and validates a deck.
func UnmarshalDeck(b []byte) (Deck, error) {
	if len(b)%(2*pointSize) != 0 {
		return nil, errors.New("zkshuffle: deck length is not a whole number of cards")
	}
	r := &reader{b: b}
	d := r.deck(len(b) / (2 * pointSize))
	return d, r.done()
}

// MarshalBinary encodes a shuffle: card count, deck, proof length, proof.
func (s *Step) MarshalBinary() ([]byte, error) {
	var proof bytes.Buffer
	if _, err := s.Proof.WriteTo(&proof); err != nil {
		return nil, err
	}
	deck, _ := s.Out.MarshalBinary()
	out := u16(len(s.Out))
	out = append(out, deck...)
	out = append(out, u32(proof.Len())...)
	return append(out, proof.Bytes()...), nil
}

func (r *reader) step() *Step {
	out := r.deck(r.u16())
	pb := r.take(r.u32())
	if r.err != nil {
		return nil
	}
	proof, err := decodeProof(pb)
	if err != nil {
		r.err = fmt.Errorf("proof: %w", err)
		return nil
	}
	return &Step{Out: out, Proof: proof}
}

// Compressed Groth16 proof on BN254: Ar (32), Bs (64), Krs (32), a count of
// commitments (4), the commitments (32 each), and their proof of knowledge (32).
const (
	proofCountAt = 32 + 64 + 32
	proofFixed   = proofCountAt + 4 + 32
)

// decodeProof reads a proof from bytes nobody has checked yet.
//
// The library's reader trusts the commitment count in the bytes and allocates
// for it before reading, so a short message claiming four billion commitments
// would take a node down. The count is checked against the real length first,
// and the encoding must be the canonical compressed one.
func decodeProof(pb []byte) (groth16.Proof, error) {
	if len(pb) < proofFixed {
		return nil, io.ErrUnexpectedEOF
	}
	count := uint64(binary.BigEndian.Uint32(pb[proofCountAt:]))
	if uint64(len(pb)) != proofFixed+32*count {
		return nil, errors.New("zkshuffle: proof length does not match its commitment count")
	}
	proof := groth16.NewProof(ecc.BN254)
	if _, err := proof.ReadFrom(bytes.NewReader(pb)); err != nil {
		return nil, err
	}
	var again bytes.Buffer
	if _, err := proof.WriteTo(&again); err != nil {
		return nil, err
	}
	if !bytes.Equal(again.Bytes(), pb) {
		return nil, errNotCanonical
	}
	return proof, nil
}

// UnmarshalStep decodes and validates a shuffle.
func UnmarshalStep(b []byte) (*Step, error) {
	r := &reader{b: b}
	s := r.step()
	if err := r.done(); err != nil {
		return nil, err
	}
	return s, nil
}

// MarshalBinary encodes a key and its proof (96 bytes).
func (k SignedKey) MarshalBinary() ([]byte, error) {
	if err := checkScalars(k.Proof.C, k.Proof.Z); err != nil {
		return nil, err
	}
	out := encodePoint(&k.Public)
	out = append(out, encodeScalar(k.Proof.C)...)
	return append(out, encodeScalar(k.Proof.Z)...), nil
}

func (r *reader) scalarPair() (c, z []byte) { return r.take(scalarSize), r.take(scalarSize) }

func (r *reader) signedKey() (k SignedKey) {
	k.Public = r.point()
	c, z := r.scalarPair()
	if r.err != nil {
		return k
	}
	if k.Proof.C, r.err = decodeScalar(c); r.err != nil {
		return k
	}
	k.Proof.Z, r.err = decodeScalar(z)
	return k
}

// UnmarshalSignedKey decodes a key and its proof.
func UnmarshalSignedKey(b []byte) (SignedKey, error) {
	r := &reader{b: b}
	k := r.signedKey()
	return k, r.done()
}

// MarshalBinary encodes a share and its proof (96 bytes).
func (s Share) MarshalBinary() ([]byte, error) {
	if err := checkScalars(s.C, s.Z); err != nil {
		return nil, err
	}
	out := encodePoint(&s.Point)
	out = append(out, encodeScalar(s.C)...)
	return append(out, encodeScalar(s.Z)...), nil
}

func (r *reader) share() (s Share) {
	s.Point = r.point()
	c, z := r.scalarPair()
	if r.err != nil {
		return s
	}
	if s.C, r.err = decodeScalar(c); r.err != nil {
		return s
	}
	s.Z, r.err = decodeScalar(z)
	return s
}

// UnmarshalShare decodes a share and its proof.
func UnmarshalShare(b []byte) (Share, error) {
	r := &reader{b: b}
	s := r.share()
	return s, r.done()
}

const handVersion = 1

// MarshalBinary encodes a whole hand: version, context, keys, shuffles, reveals.
func (h *Hand) MarshalBinary() ([]byte, error) {
	if len(h.Keys) > 0xff || len(h.Steps) != len(h.Keys) || len(h.Reveals) > maxCards || len(h.Context) > 0xffff {
		return nil, errors.New("zkshuffle: hand does not fit the encoding")
	}
	out := []byte{handVersion}
	out = append(out, u16(len(h.Context))...)
	out = append(out, h.Context...)
	out = append(out, byte(len(h.Keys)))
	for i := range h.Keys {
		b, err := h.Keys[i].MarshalBinary()
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	for _, s := range h.Steps {
		b, err := s.MarshalBinary()
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	out = append(out, u16(len(h.Reveals))...)
	for _, rv := range h.Reveals {
		if len(rv.Shares) != len(h.Keys) || rv.Position < 0 || rv.Position > 0xffff {
			return nil, errors.New("zkshuffle: reveal does not fit the encoding")
		}
		out = append(out, u16(rv.Position)...)
		for _, sh := range rv.Shares {
			b, err := sh.MarshalBinary()
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
	}
	return out, nil
}

// UnmarshalHand decodes and validates a hand. It does not verify it: pass the
// result to Verifier.VerifyHand.
func UnmarshalHand(b []byte) (*Hand, error) {
	r := &reader{b: b}
	if v := r.take(1); v != nil && v[0] != handVersion {
		return nil, fmt.Errorf("zkshuffle: hand version %d is not supported", v[0])
	}
	h := &Hand{}
	h.Context = append([]byte(nil), r.take(r.u16())...)
	nk := 0
	if v := r.take(1); v != nil {
		nk = int(v[0])
	}
	for i := 0; i < nk && r.err == nil; i++ {
		h.Keys = append(h.Keys, r.signedKey())
	}
	for i := 0; i < nk && r.err == nil; i++ {
		h.Steps = append(h.Steps, r.step())
	}
	nr := r.u16()
	if nr > maxCards {
		return nil, errors.New("zkshuffle: too many reveals")
	}
	for i := 0; i < nr && r.err == nil; i++ {
		rv := Reveal{Position: r.u16()}
		for j := 0; j < nk && r.err == nil; j++ {
			rv.Shares = append(rv.Shares, r.share())
		}
		h.Reveals = append(h.Reveals, rv)
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return h, nil
}

// WriteTo writes the verifier: card count, then the Groth16 verifying key.
func (v *Verifier) WriteTo(w io.Writer) (int64, error) {
	if _, err := w.Write(u16(v.N)); err != nil {
		return 0, err
	}
	n, err := v.VK.WriteTo(w)
	return n + 2, err
}

// ReadVerifier reads what WriteTo wrote. The verifying key is trusted input
// (it ships with the software or sits in chain state): do not feed this bytes
// from a player.
func ReadVerifier(rd io.Reader) (*Verifier, error) {
	var nb [2]byte
	if _, err := io.ReadFull(rd, nb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(nb[:]))
	if n == 0 || n > maxCards {
		return nil, fmt.Errorf("zkshuffle: verifier for %d cards", n)
	}
	vk := groth16.NewVerifyingKey(ecc.BN254)
	if _, err := vk.ReadFrom(rd); err != nil {
		return nil, fmt.Errorf("verifying key: %w", err)
	}
	// The key, two decks of n cards at four coordinates a card, plus any
	// commitment wires the circuit's range checks add.
	if got := vk.NbPublicWitness(); got < 2+8*n {
		return nil, fmt.Errorf("zkshuffle: verifying key has %d public inputs, a %d-card shuffle needs %d", got, n, 2+8*n)
	}
	return &Verifier{N: n, VK: vk}, nil
}
