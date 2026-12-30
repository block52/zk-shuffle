package neff

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

// Curve is the group the wire formats and Session are fixed to: edwards25519,
// for its 32-byte points. The functions that take a Suite work on any kyber
// group and are kept for measuring.
var Curve Suite = edwards25519.NewBlakeSHA256Ed25519()

// Wire sizes, in bytes.
const (
	PointSize  = 32
	ScalarSize = 32
	KeySize    = PointSize + 2*ScalarSize // a key and its proof of possession
	ShareSize  = PointSize + 2*ScalarSize
	CardSize   = 2 * PointSize
	// MaxCards bounds decoders so a hostile count cannot make them allocate.
	MaxCards = 1 << 8
)

// DecodePoint reads a point and refuses anything but the one canonical
// encoding of a point in the prime-order subgroup.
func DecodePoint(b []byte) (kyber.Point, error) {
	if len(b) != PointSize {
		return nil, errors.New("neff: point must be 32 bytes")
	}
	p := Curve.Point()
	if err := p.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("neff: %w", err)
	}
	if !bytes.Equal(mustBytes(p), b) {
		return nil, errors.New("neff: point is not canonically encoded")
	}
	if err := CheckPoint(Curve, p); err != nil {
		return nil, err
	}
	return p, nil
}

// DecodeScalar reads a scalar and refuses a value that is not reduced.
func DecodeScalar(b []byte) (kyber.Scalar, error) {
	if len(b) != ScalarSize {
		return nil, errors.New("neff: scalar must be 32 bytes")
	}
	s := Curve.Scalar()
	if err := s.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("neff: %w", err)
	}
	if !bytes.Equal(mustBytes(s), b) {
		return nil, errors.New("neff: scalar is not canonically encoded")
	}
	return s, nil
}

// DecodeDeck reads n cards.
func DecodeDeck(b []byte, n int) (Deck, error) {
	if n < 2 || n > MaxCards || len(b) != n*CardSize {
		return nil, errors.New("neff: wrong deck length")
	}
	d := make(Deck, n)
	for i := range d {
		var err error
		if d[i].X, err = DecodePoint(b[i*CardSize : i*CardSize+PointSize]); err != nil {
			return nil, fmt.Errorf("position %d: %w", i, err)
		}
		if d[i].Y, err = DecodePoint(b[i*CardSize+PointSize : (i+1)*CardSize]); err != nil {
			return nil, fmt.Errorf("position %d: %w", i, err)
		}
	}
	return d, nil
}

// Key is a shuffler's public key with a proof that they hold its secret.
// Without the proof a second shuffler could publish "my key minus yours" and
// hold the joint secret alone.
type Key struct {
	Public kyber.Point
	C, Z   kyber.Scalar
}

func keyChallenge(ctx []byte, pub, a kyber.Point) kyber.Scalar {
	h := sha256.New()
	h.Write([]byte("block52/neff-key/v1"))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(ctx)))
	h.Write(n[:])
	h.Write(ctx)
	h.Write(mustBytes(pub))
	h.Write(mustBytes(a))
	return Curve.Scalar().Pick(Curve.XOF(h.Sum(nil)))
}

// NewKey makes a fresh key for a hand, with its proof of possession.
func NewKey(ctx []byte) (secret kyber.Scalar, key Key) {
	secret = Curve.Scalar().Pick(Curve.RandomStream())
	pub := Curve.Point().Mul(secret, nil)
	w := Curve.Scalar().Pick(Curve.RandomStream())
	c := keyChallenge(ctx, pub, Curve.Point().Mul(w, nil))
	return secret, Key{Public: pub, C: c, Z: Curve.Scalar().Add(w, Curve.Scalar().Mul(c, secret))}
}

// VerifyKey checks a key's proof of possession for this hand.
func VerifyKey(ctx []byte, k Key) error {
	if k.Public == nil || k.C == nil || k.Z == nil {
		return errors.New("neff: incomplete key")
	}
	if err := CheckKey(Curve, k.Public); err != nil {
		return err
	}
	a := Curve.Point().Sub(Curve.Point().Mul(k.Z, nil), Curve.Point().Mul(k.C, k.Public))
	if !keyChallenge(ctx, k.Public, a).Equal(k.C) {
		return errors.New("neff: key proof does not verify")
	}
	return nil
}

// Bytes encodes the key: public point, C, Z (96 bytes).
func (k Key) Bytes() []byte {
	return append(append(mustBytes(k.Public), mustBytes(k.C)...), mustBytes(k.Z)...)
}

// DecodeKey reads a key. It does not verify it.
func DecodeKey(b []byte) (k Key, err error) {
	if len(b) != KeySize {
		return k, errors.New("neff: key must be 96 bytes")
	}
	if k.Public, err = DecodePoint(b[:PointSize]); err != nil {
		return k, err
	}
	if k.C, err = DecodeScalar(b[PointSize : PointSize+ScalarSize]); err != nil {
		return k, err
	}
	k.Z, err = DecodeScalar(b[PointSize+ScalarSize:])
	return k, err
}

// DecodeShare reads a share. It does not verify it.
func DecodeShare(b []byte) (sh Share, err error) {
	if len(b) != ShareSize {
		return sh, errors.New("neff: share must be 96 bytes")
	}
	if sh.D, err = DecodePoint(b[:PointSize]); err != nil {
		return sh, err
	}
	if sh.C, err = DecodeScalar(b[PointSize : PointSize+ScalarSize]); err != nil {
		return sh, err
	}
	sh.Z, err = DecodeScalar(b[PointSize+ScalarSize:])
	return sh, err
}

// Step is one shuffle on the wire: the new deck and its proof.
type Step struct {
	Out   Deck
	Proof []byte
}

var (
	proofSizes   = map[int]int{}
	proofSizesMu sync.Mutex
)

// ProofSize is the exact length of a shuffle proof for n cards. Every honest
// proof for one deck size has one length, so a decoder can refuse any other
// before doing any work. It is found once per size by making a proof.
func ProofSize(n int) int {
	proofSizesMu.Lock()
	defer proofSizesMu.Unlock()
	if size, ok := proofSizes[n]; ok {
		return size
	}
	h := Curve.Point().Mul(Curve.Scalar().One(), nil)
	_, prf, err := Shuffle(Curve, nil, h, NewDeck(Curve, n))
	if err != nil {
		panic(err) // a shuffle of the plain deck cannot fail
	}
	proofSizes[n] = len(prf)
	return len(prf)
}

// Bytes encodes the shuffle: card count (2 bytes), deck, proof.
func (st *Step) Bytes() []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(st.Out)))
	out = append(out, st.Out.Bytes()...)
	return append(out, st.Proof...)
}

// DecodeStep reads a shuffle. It does not verify it.
func DecodeStep(b []byte) (*Step, error) {
	if len(b) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(b))
	if n < 2 || n > MaxCards {
		return nil, fmt.Errorf("neff: shuffle of %d cards", n)
	}
	if len(b) != 2+n*CardSize+ProofSize(n) {
		return nil, errors.New("neff: wrong shuffle length")
	}
	deck, err := DecodeDeck(b[2:2+n*CardSize], n)
	if err != nil {
		return nil, err
	}
	return &Step{Out: deck, Proof: append([]byte(nil), b[2+n*CardSize:]...)}, nil
}
