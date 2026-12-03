package zkshuffle

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

const (
	pointSize  = 32
	scalarSize = 32
)

var (
	errNotOnCurve   = errors.New("zkshuffle: point is not on the curve")
	errNotInGroup   = errors.New("zkshuffle: point is not in the prime-order subgroup")
	errIdentity     = errors.New("zkshuffle: point is the identity")
	errNotCanonical = errors.New("zkshuffle: encoding is not canonical")
)

// checkPoint refuses anything that is not a point of the prime-order subgroup.
// BabyJubJub has cofactor 8, so being on the curve is not enough: a point with
// a small-order part lets a prover cheat a share proof one time in eight.
func checkPoint(p *Point) error {
	if !p.IsOnCurve() {
		return errNotOnCurve
	}
	c := curve()
	var q Point
	q.ScalarMultiplication(p, &c.Order) // not reduced mod the order by the library
	if !q.IsZero() {
		return errNotInGroup
	}
	return nil
}

// checkKey is checkPoint plus "not the identity".
func checkKey(p *Point) error {
	if err := checkPoint(p); err != nil {
		return err
	}
	if p.IsZero() {
		return errIdentity
	}
	return nil
}

func checkDeck(d Deck) error {
	for i := range d {
		if err := checkPoint(&d[i].C1); err != nil {
			return fmt.Errorf("position %d C1: %w", i, err)
		}
		if err := checkPoint(&d[i].C2); err != nil {
			return fmt.Errorf("position %d C2: %w", i, err)
		}
	}
	return nil
}

func encodePoint(p *Point) []byte {
	b := p.Bytes()
	return b[:]
}

// decodePoint reads a compressed point and validates it.
func decodePoint(b []byte) (Point, error) {
	var p Point
	if len(b) != pointSize {
		return p, fmt.Errorf("zkshuffle: point is %d bytes, want %d", len(b), pointSize)
	}
	if _, err := p.SetBytes(b); err != nil {
		return p, err
	}
	if err := checkPoint(&p); err != nil {
		return p, err
	}
	if again := p.Bytes(); string(again[:]) != string(b) {
		return p, errNotCanonical
	}
	return p, nil
}

func encodeScalar(s *big.Int) []byte {
	out := make([]byte, scalarSize)
	s.FillBytes(out)
	return out
}

func decodeScalar(b []byte) (*big.Int, error) {
	if len(b) != scalarSize {
		return nil, fmt.Errorf("zkshuffle: scalar is %d bytes, want %d", len(b), scalarSize)
	}
	s := new(big.Int).SetBytes(b)
	c := curve()
	if s.Cmp(&c.Order) >= 0 {
		return nil, errNotCanonical
	}
	return s, nil
}

// challenge is the Fiat-Shamir hash: a domain tag and length-prefixed parts,
// reduced into the scalar field. SHA-512 keeps the reduction bias negligible.
func challenge(tag string, parts ...[]byte) *big.Int {
	h := sha512.New()
	var n [4]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	write([]byte(tag))
	for _, p := range parts {
		write(p)
	}
	c := curve()
	x := new(big.Int).SetBytes(h.Sum(nil))
	return x.Mod(x, &c.Order)
}
