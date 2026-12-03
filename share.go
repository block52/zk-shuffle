package zkshuffle

import (
	"encoding/binary"
	"errors"
	"math/big"
)

// Share is one key holder's decryption share of a card (C1 * secret) with a
// Chaum-Pedersen proof that it was made with the secret behind their public
// key. Without the proof a holder could hand over a wrong share and turn the
// card into a different one, or into nothing.
type Share struct {
	Point Point
	C, Z  *big.Int
}

func shareChallenge(ctx []byte, position int, ct *Ciphertext, pub, share, a1, a2 *Point) *big.Int {
	var pos [4]byte
	binary.BigEndian.PutUint32(pos[:], uint32(position))
	return challenge(tagShare, ctx, pos[:],
		encodePoint(&ct.C1), encodePoint(&ct.C2), encodePoint(pub), encodePoint(share),
		encodePoint(a1), encodePoint(a2))
}

// ProveShare makes kp's share of the card at position, bound to ctx.
func ProveShare(ctx []byte, position int, ct Ciphertext, kp KeyPair) (Share, error) {
	k, err := RandomScalar()
	if err != nil {
		return Share{}, err
	}
	c := curve()
	s := DecryptShare(ct, kp.Secret)
	var a1, a2 Point
	a1.ScalarMultiplication(&c.Base, k)
	a2.ScalarMultiplication(&ct.C1, k)
	ch := shareChallenge(ctx, position, &ct, &kp.Public, &s, &a1, &a2)
	z := new(big.Int).Mul(ch, kp.Secret)
	z.Add(z, k).Mod(z, &c.Order)
	return Share{Point: s, C: ch, Z: z}, nil
}

// VerifyShare checks that sh is pub's share of ct: log_B(pub) = log_C1(share).
// ct must come from a verified deck and pub from a verified key.
func VerifyShare(ctx []byte, position int, ct Ciphertext, pub Point, sh Share) error {
	if err := checkPoint(&sh.Point); err != nil {
		return err
	}
	if err := checkScalars(sh.C, sh.Z); err != nil {
		return err
	}
	c := curve()
	// A1 = z*B - c*pub, A2 = z*C1 - c*share
	var a1, a2, t Point
	a1.ScalarMultiplication(&c.Base, sh.Z)
	t.ScalarMultiplication(&pub, sh.C)
	t.Neg(&t)
	a1.Add(&a1, &t)
	a2.ScalarMultiplication(&ct.C1, sh.Z)
	t.ScalarMultiplication(&sh.Point, sh.C)
	t.Neg(&t)
	a2.Add(&a2, &t)
	if shareChallenge(ctx, position, &ct, &pub, &sh.Point, &a1, &a2).Cmp(sh.C) != 0 {
		return errors.New("zkshuffle: share proof does not verify")
	}
	return nil
}
