package zkshuffle

import (
	"errors"
	"fmt"
	"math/big"
)

// KeyProof is a Schnorr proof that the holder knows the secret of a public key.
//
// The joint key is the sum of the shufflers' keys. Without this proof the
// second shuffler could publish "my key minus yours", know the joint secret
// alone and read the whole deck (a rogue-key attack).
type KeyProof struct{ C, Z *big.Int }

// SignedKey is a public key with its proof.
type SignedKey struct {
	Public Point
	Proof  KeyProof
}

const (
	tagKey   = "block52/zk-shuffle/key/v1"
	tagShare = "block52/zk-shuffle/share/v1"
)

// ProveKey proves knowledge of kp.Secret, bound to ctx (the hand: chain,
// table, hand number) so the proof cannot be replayed in another hand.
func ProveKey(ctx []byte, kp KeyPair) (SignedKey, error) {
	k, err := RandomScalar()
	if err != nil {
		return SignedKey{}, err
	}
	c := curve()
	var a Point
	a.ScalarMultiplication(&c.Base, k)
	ch := challenge(tagKey, ctx, encodePoint(&kp.Public), encodePoint(&a))
	z := new(big.Int).Mul(ch, kp.Secret)
	z.Add(z, k).Mod(z, &c.Order)
	return SignedKey{Public: kp.Public, Proof: KeyProof{C: ch, Z: z}}, nil
}

// VerifyKey checks a key and its proof for this hand.
func VerifyKey(ctx []byte, sk SignedKey) error {
	if err := checkKey(&sk.Public); err != nil {
		return err
	}
	if err := checkScalars(sk.Proof.C, sk.Proof.Z); err != nil {
		return err
	}
	c := curve()
	// A = z*B - c*P
	var zb, cp, a Point
	zb.ScalarMultiplication(&c.Base, sk.Proof.Z)
	cp.ScalarMultiplication(&sk.Public, sk.Proof.C)
	cp.Neg(&cp)
	a.Add(&zb, &cp)
	if challenge(tagKey, ctx, encodePoint(&sk.Public), encodePoint(&a)).Cmp(sk.Proof.C) != 0 {
		return errors.New("zkshuffle: key proof does not verify")
	}
	return nil
}

func checkScalars(xs ...*big.Int) error {
	c := curve()
	for _, x := range xs {
		if x == nil || x.Sign() < 0 || x.Cmp(&c.Order) >= 0 {
			return errors.New("zkshuffle: scalar out of range")
		}
	}
	return nil
}

// VerifiedJointKey checks every key's proof and returns the joint key.
func VerifiedJointKey(ctx []byte, keys []SignedKey) (Point, error) {
	if len(keys) == 0 {
		return Point{}, errors.New("zkshuffle: no keys")
	}
	pks := make([]Point, len(keys))
	for i := range keys {
		if err := VerifyKey(ctx, keys[i]); err != nil {
			return Point{}, fmt.Errorf("key %d: %w", i, err)
		}
		pks[i] = keys[i].Public
	}
	pk := JointKey(pks...)
	if err := checkKey(&pk); err != nil {
		return Point{}, fmt.Errorf("joint key: %w", err)
	}
	return pk, nil
}
