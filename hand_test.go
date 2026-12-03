package zkshuffle

import (
	"bytes"
	"errors"
	"math/big"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

var (
	smallOnce sync.Once
	smallKeys *Keys
)

func small(t *testing.T) *Keys {
	t.Helper()
	smallOnce.Do(func() {
		k, err := Setup(4)
		if err != nil {
			panic(err)
		}
		smallKeys = k
	})
	return smallKeys
}

// lowOrder is (0, -1): on the curve, order 2, outside the prime-order subgroup.
func lowOrder() Point {
	var p Point
	p.X.SetZero()
	p.Y.SetOne()
	p.Y.Neg(&p.Y)
	return p
}

// playHand runs a version 1 hand (button player, then validator) and reveals
// the given positions.
func playHand(t *testing.T, keys *Keys, ctx []byte, positions []int) (*Hand, []KeyPair) {
	t.Helper()
	h := &Hand{Context: ctx}
	var kps []KeyPair
	var pubs []Point
	for i := 0; i < 2; i++ {
		kp, err := NewKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		sk, err := ProveKey(ctx, kp)
		if err != nil {
			t.Fatal(err)
		}
		kps = append(kps, kp)
		pubs = append(pubs, kp.Public)
		h.Keys = append(h.Keys, sk)
	}
	pk := JointKey(pubs...)
	deck := NewDeck(keys.N)
	for range kps {
		step, err := keys.Shuffle(pk, deck)
		if err != nil {
			t.Fatal(err)
		}
		h.Steps = append(h.Steps, step)
		deck = step.Out
	}
	for _, pos := range positions {
		rv := Reveal{Position: pos}
		for _, kp := range kps {
			sh, err := ProveShare(ctx, pos, deck[pos], kp)
			if err != nil {
				t.Fatal(err)
			}
			rv.Shares = append(rv.Shares, sh)
		}
		h.Reveals = append(h.Reveals, rv)
	}
	return h, kps
}

func roundTrip(t *testing.T, h *Hand) *Hand {
	t.Helper()
	b, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	out, err := UnmarshalHand(b)
	if err != nil {
		t.Fatal(err)
	}
	again, err := out.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, again) {
		t.Fatal("hand encoding is not stable")
	}
	return out
}

func wantStage(t *testing.T, err error, stage string, index int) {
	t.Helper()
	var se *StepError
	if !errors.As(err, &se) {
		t.Fatalf("want a %s %d failure, got %v", stage, index, err)
	}
	if se.Stage != stage || se.Index != index {
		t.Fatalf("want a %s %d failure, got %v", stage, index, err)
	}
}

func TestVerifyHand(t *testing.T) {
	keys := small(t)
	ctx := []byte("pokerchain/0xtable/hand-7")
	h, _ := playHand(t, keys, ctx, []int{2, 0, 3, 1})

	// The verifier is rebuilt from bytes, as the chain and the sidecar will.
	var vkb bytes.Buffer
	if _, err := keys.Verifier.WriteTo(&vkb); err != nil {
		t.Fatal(err)
	}
	v, err := ReadVerifier(&vkb)
	if err != nil {
		t.Fatal(err)
	}

	opened, err := v.VerifyHand(roundTrip(t, h))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for i, o := range opened {
		if o.Position != h.Reveals[i].Position {
			t.Fatalf("reveal %d: position %d, want %d", i, o.Position, h.Reveals[i].Position)
		}
		seen[o.Card] = true
	}
	if len(seen) != keys.N {
		t.Fatalf("opened %d distinct cards, want %d", len(seen), keys.N)
	}
}

func TestVerifyHandRefuses(t *testing.T) {
	keys := small(t)
	ctx := []byte("hand-1")
	fresh := func() *Hand { h, _ := playHand(t, keys, ctx, []int{0, 1}); return h }

	t.Run("another hand's context", func(t *testing.T) {
		h := fresh()
		h.Context = []byte("hand-2")
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "keys", 0)
	})
	t.Run("swapped output", func(t *testing.T) {
		h := fresh()
		o := h.Steps[1].Out
		o[0], o[1] = o[1], o[0]
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "shuffle", 1)
	})
	t.Run("shuffles out of order", func(t *testing.T) {
		h := fresh()
		h.Steps[0], h.Steps[1] = h.Steps[1], h.Steps[0]
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "shuffle", 0)
	})
	t.Run("a missing shuffle", func(t *testing.T) {
		h := fresh()
		h.Steps = h.Steps[:1]
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "keys", 0)
	})
	t.Run("share for another position", func(t *testing.T) {
		h := fresh()
		h.Reveals[0].Shares, h.Reveals[1].Shares = h.Reveals[1].Shares, h.Reveals[0].Shares
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "reveal", 0)
	})
	t.Run("a wrong share", func(t *testing.T) {
		h := fresh()
		c := curve()
		h.Reveals[1].Shares[0].Point.Add(&h.Reveals[1].Shares[0].Point, &c.Base)
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "reveal", 1)
	})
	t.Run("a share with a low-order part", func(t *testing.T) {
		h := fresh()
		lo := lowOrder()
		h.Reveals[0].Shares[1].Point.Add(&h.Reveals[0].Shares[1].Point, &lo)
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "reveal", 0)
		if !errors.Is(err, errNotInGroup) {
			t.Fatalf("want the subgroup check to refuse it, got %v", err)
		}
	})
	t.Run("a position revealed twice", func(t *testing.T) {
		h := fresh()
		h.Reveals = append(h.Reveals, h.Reveals[0])
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "reveal", 2)
	})
	t.Run("a position out of range", func(t *testing.T) {
		h := fresh()
		h.Reveals[0].Position = keys.N
		_, err := keys.VerifyHand(h)
		wantStage(t, err, "reveal", 0)
	})
}

// A second shuffler who publishes "my key minus yours" would know the joint
// secret alone. The key proof stops it: they cannot prove that key.
func TestRogueKeyRefused(t *testing.T) {
	ctx := []byte("hand-1")
	honest, _ := NewKeyPair()
	attacker, _ := NewKeyPair()
	var neg, rogue Point
	neg.Neg(&honest.Public)
	rogue.Add(&attacker.Public, &neg)

	forged, err := ProveKey(ctx, KeyPair{Secret: attacker.Secret, Public: rogue})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKey(ctx, forged); err == nil {
		t.Fatal("a rogue key passed its proof")
	}
	good, _ := ProveKey(ctx, honest)
	if _, err := VerifiedJointKey(ctx, []SignedKey{good, forged}); err == nil {
		t.Fatal("a joint key with a rogue key was accepted")
	}
	if err := VerifyKey([]byte("hand-2"), good); err == nil {
		t.Fatal("a key proof was accepted in another hand")
	}
}

func TestPointChecks(t *testing.T) {
	lo := lowOrder()
	if !lo.IsOnCurve() {
		t.Fatal("test point should be on the curve")
	}
	if err := checkPoint(&lo); !errors.Is(err, errNotInGroup) {
		t.Fatalf("low-order point: %v", err)
	}
	var off Point
	off.X.SetUint64(1)
	off.Y.SetUint64(1)
	if err := checkPoint(&off); !errors.Is(err, errNotOnCurve) {
		t.Fatalf("point off the curve: %v", err)
	}
	id := identity()
	if err := checkPoint(&id); err != nil {
		t.Fatalf("identity is a valid deck point: %v", err)
	}
	if err := checkKey(&id); !errors.Is(err, errIdentity) {
		t.Fatalf("identity as a key: %v", err)
	}
	if _, err := decodePoint(encodePoint(&lo)); err == nil {
		t.Fatal("decoded a low-order point")
	}
	// A y coordinate of p + 1 decodes to the same point as 1: not canonical.
	y := new(big.Int).Add(fr.Modulus(), big.NewInt(1))
	if y.BitLen() <= 255 {
		be := make([]byte, 32)
		y.FillBytes(be)
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			be[i], be[j] = be[j], be[i]
		}
		if _, err := decodePoint(be); err == nil {
			t.Fatal("decoded a non-canonical point")
		}
	}

	keys := small(t)
	kp, _ := NewKeyPair()
	bad := NewDeck(keys.N)
	bad[1].C1 = lo
	step, err := keys.Shuffle(kp.Public, NewDeck(keys.N))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Verify(kp.Public, bad, step); !errors.Is(err, errNotInGroup) {
		t.Fatalf("deck with a low-order point: %v", err)
	}
	if err := keys.Verify(lo, NewDeck(keys.N), step); err == nil {
		t.Fatal("a low-order joint key was accepted")
	}
	if _, err := keys.Shuffle(id, NewDeck(keys.N)); err == nil {
		t.Fatal("shuffled under the identity key")
	}
}

func TestDecodeRefusesGarbage(t *testing.T) {
	keys := small(t)
	h, _ := playHand(t, keys, []byte("hand-1"), []int{0})
	b, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalHand(append(append([]byte(nil), b...), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	for cut := 0; cut < len(b); cut += 7 {
		if _, err := UnmarshalHand(b[:cut]); err == nil {
			t.Fatalf("hand cut at %d bytes accepted", cut)
		}
	}
	// Flipping any one byte must never yield a hand that verifies.
	for i := 0; i < len(b); i += 3 {
		c := append([]byte(nil), b...)
		c[i] ^= 0x01
		got, err := UnmarshalHand(c)
		if err != nil {
			continue
		}
		if _, err := keys.VerifyHand(got); err == nil {
			t.Fatalf("hand with byte %d flipped still verifies", i)
		}
	}
}

func FuzzUnmarshalHand(f *testing.F) {
	keys, err := Setup(4)
	if err != nil {
		f.Fatal(err)
	}
	h := &Hand{Context: []byte("hand-1")}
	kp, _ := NewKeyPair()
	sk, _ := ProveKey(h.Context, kp)
	h.Keys = []SignedKey{sk}
	step, err := keys.Shuffle(kp.Public, NewDeck(4))
	if err != nil {
		f.Fatal(err)
	}
	h.Steps = []*Step{step}
	sh, _ := ProveShare(h.Context, 0, step.Out[0], kp)
	h.Reveals = []Reveal{{Position: 0, Shares: []Share{sh}}}
	seed, _ := h.MarshalBinary()
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := UnmarshalHand(b)
		if err != nil {
			return
		}
		again, err := got.MarshalBinary()
		if err != nil {
			t.Fatalf("decoded hand does not encode: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatal("decoding is not canonical")
		}
		_, _ = keys.VerifyHand(got)
	})
}

// TestHandFullDeck times checking a whole 52-card hand from bytes:
// ZK_N=52 go test -run HandFullDeck -v -timeout 30m
func TestHandFullDeck(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ZK_N"))
	if n == 0 {
		t.Skip("set ZK_N=52 to run")
	}
	keys, err := Setup(n)
	if err != nil {
		t.Fatal(err)
	}
	// A 9-handed hold'em hand to showdown opens at most 18 hole cards and 5 board cards.
	positions := make([]int, 23)
	for i := range positions {
		positions[i] = i
	}
	h, _ := playHand(t, keys, []byte("pokerchain/0xtable/hand-7"), positions)
	b, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var vkb bytes.Buffer
	keys.Verifier.WriteTo(&vkb)
	vkSize := vkb.Len()
	v, err := ReadVerifier(&vkb)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := h.Steps[0].MarshalBinary()
	sh, _ := h.Reveals[0].Shares[0].MarshalBinary()
	t.Logf("n=%d hand %d B (shuffle %d B each, share %d B each, %d reveals), verifying key %d B", n, len(b), len(one), len(sh), len(positions), vkSize)

	const rounds = 20
	var decode, verify time.Duration
	for i := 0; i < rounds; i++ {
		start := time.Now()
		got, err := UnmarshalHand(b)
		if err != nil {
			t.Fatal(err)
		}
		decode += time.Since(start)
		start = time.Now()
		if _, err := v.VerifyHand(got); err != nil {
			t.Fatal(err)
		}
		verify += time.Since(start)
	}
	t.Logf("n=%d decode+validate %v, verify hand %v (mean of %d)", n, (decode / rounds).Round(10*time.Microsecond), (verify / rounds).Round(10*time.Microsecond), rounds)
}
