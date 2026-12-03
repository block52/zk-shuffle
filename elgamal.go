package zkshuffle

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	edwards "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
)

// Point is a BabyJubJub point.
type Point = edwards.PointAffine

// Ciphertext is an ElGamal ciphertext (C1 = r*B, C2 = M + r*PK).
type Ciphertext struct{ C1, C2 Point }

// Deck is the encrypted deck, position by position.
type Deck []Ciphertext

func curve() edwards.CurveParams { return edwards.GetEdwardsCurve() }

func identity() Point {
	var p Point
	p.X.SetZero()
	p.Y.SetOne()
	return p
}

// RandomScalar returns a uniform scalar in [1, order).
func RandomScalar() (*big.Int, error) {
	c := curve()
	for {
		s, err := rand.Int(rand.Reader, &c.Order)
		if err != nil {
			return nil, err
		}
		if s.Sign() != 0 {
			return s, nil
		}
	}
}

// KeyPair is one shuffler's key.
type KeyPair struct {
	Secret *big.Int
	Public Point
}

// NewKeyPair makes a fresh key.
func NewKeyPair() (KeyPair, error) {
	s, err := RandomScalar()
	if err != nil {
		return KeyPair{}, err
	}
	var pk Point
	c := curve()
	pk.ScalarMultiplication(&c.Base, s)
	return KeyPair{Secret: s, Public: pk}, nil
}

// JointKey adds the shufflers' public keys.
func JointKey(pks ...Point) Point {
	sum := identity()
	for i := range pks {
		sum.Add(&sum, &pks[i])
	}
	return sum
}

// cardPoint encodes card i (0-based) as (i+1)*B.
func cardPoint(i int) Point {
	c := curve()
	var p Point
	p.ScalarMultiplication(&c.Base, big.NewInt(int64(i+1)))
	return p
}

// NewDeck is the plain deck of n cards: C1 = identity, C2 = the card point.
// Anyone can compute it; the first shuffle hides the order.
func NewDeck(n int) Deck {
	d := make(Deck, n)
	for i := range d {
		d[i] = Ciphertext{C1: identity(), C2: cardPoint(i)}
	}
	return d
}

// reencrypt adds a fresh encryption of zero under pk.
func reencrypt(ct Ciphertext, pk Point, r *big.Int) Ciphertext {
	c := curve()
	var a, b Point
	a.ScalarMultiplication(&c.Base, r)
	b.ScalarMultiplication(&pk, r)
	var out Ciphertext
	out.C1.Add(&ct.C1, &a)
	out.C2.Add(&ct.C2, &b)
	return out
}

// DecryptShare is one key holder's share of a card: C1 * secret.
func DecryptShare(ct Ciphertext, secret *big.Int) Point {
	var s Point
	s.ScalarMultiplication(&ct.C1, secret)
	return s
}

// OpenCard combines every key holder's share and returns the card index.
func OpenCard(ct Ciphertext, shares []Point, deckSize int) (int, error) {
	sum := identity()
	for i := range shares {
		sum.Add(&sum, &shares[i])
	}
	var neg, m Point
	neg.Neg(&sum)
	m.Add(&ct.C2, &neg)
	for i := 0; i < deckSize; i++ {
		cp := cardPoint(i)
		if m.Equal(&cp) {
			return i, nil
		}
	}
	return 0, fmt.Errorf("zkshuffle: shares do not open to a card in a deck of %d", deckSize)
}

func feOf(x *big.Int) fr.Element {
	var e fr.Element
	e.SetBigInt(x)
	return e
}
