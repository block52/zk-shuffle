package neff

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"testing"

	"go.dedis.ch/kyber/v4"
)

// hand is one hand's messages, as bytes, the way a chain would receive them.
type hand struct {
	ctx     []byte
	secrets []kyber.Scalar
	keys    [][]byte
	steps   [][]byte
}

// newHand makes keys and shuffles for k shufflers over n cards.
func newHand(t testing.TB, ctx []byte, n, k int) *hand {
	t.Helper()
	h := &hand{ctx: ctx}
	var pubs []kyber.Point
	for i := 0; i < k; i++ {
		secret, key := NewKey(ctx)
		h.secrets = append(h.secrets, secret)
		h.keys = append(h.keys, key.Bytes())
		pubs = append(pubs, key.Public)
	}
	joint := JointKey(Curve, pubs...)
	deck := NewDeck(Curve, n)
	for i := 0; i < k; i++ {
		out, prf, err := Shuffle(Curve, ctx, joint, deck)
		if err != nil {
			t.Fatal(err)
		}
		h.steps = append(h.steps, (&Step{Out: out, Proof: prf}).Bytes())
		deck = out
	}
	return h
}

// reload stores and restores a session, as a chain does between transactions.
func reload(t testing.TB, s *Session) *Session {
	t.Helper()
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := UnmarshalSession(b)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	again, _ := s2.MarshalBinary()
	if !bytes.Equal(b, again) {
		t.Fatal("a reloaded session encodes differently")
	}
	return s2
}

// apply feeds the keys and shuffles through the decoders and seals the deck.
func apply(t testing.TB, h *hand, n int, seed []byte) *Session {
	t.Helper()
	s, err := NewSession(h.ctx, n, len(h.keys))
	if err != nil {
		t.Fatal(err)
	}
	for i := len(h.keys) - 1; i >= 0; i-- { // any order
		key, err := DecodeKey(h.keys[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddKey(i, key); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		s = reload(t, s)
	}
	for i, b := range h.steps {
		step, err := DecodeStep(b)
		if err != nil {
			t.Fatal(err)
		}
		if slot, ok := s.NextShuffler(); !ok || slot != i {
			t.Fatalf("next shuffler = %d %v, want %d", slot, ok, i)
		}
		if err := s.AddShuffle(i, step); err != nil {
			t.Fatalf("shuffle %d: %v", i, err)
		}
		s = reload(t, s)
	}
	if err := s.Seal(seed); err != nil {
		t.Fatal(err)
	}
	return reload(t, s)
}

// share makes slot's share for a position and passes it through the wire.
func (h *hand) share(t testing.TB, s *Session, slot, pos int) Share {
	t.Helper()
	card, err := s.Card(pos)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := DecodeShare(ProveShare(Curve, h.ctx, pos, card, h.secrets[slot]).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

// A whole deck dealt through the session, stored and reloaded after every
// message, opens 52 different cards. With one shuffler too.
func TestSessionDealsAFullDeck(t *testing.T) {
	for _, k := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("%d shufflers", k), func(t *testing.T) {
			h := newHand(t, []byte("chain/table/1/0"), 52, k)
			s := apply(t, h, 52, []byte("block hash"))
			var cards []int
			for pos := 0; pos < 52; pos++ {
				for slot := 0; slot < k; slot++ {
					card, opened, err := s.AddShare(slot, pos, h.share(t, s, slot, pos))
					if err != nil {
						t.Fatalf("share %d/%d: %v", pos, slot, err)
					}
					if opened != (slot == k-1) {
						t.Fatalf("position %d opened=%v after share %d", pos, opened, slot)
					}
					if opened {
						cards = append(cards, card)
					}
					if pos%13 == 0 {
						s = reload(t, s)
					}
				}
				if c, ok := s.Opened(pos); !ok || c != cards[len(cards)-1] {
					t.Fatalf("Opened(%d) = %d %v", pos, c, ok)
				}
			}
			sort.Ints(cards)
			for i, c := range cards {
				if c != i {
					t.Fatalf("not a full deck: %v", cards)
				}
			}
		})
	}
}

// The seal decides the order: a lone shuffler who knows their own permutation
// still gets a different deal for a different seed.
func TestSealDecidesTheOrder(t *testing.T) {
	h := newHand(t, []byte("chain/table/2/0"), 8, 1)
	a := apply(t, h, 8, []byte("block A"))
	b := apply(t, h, 8, []byte("block B"))
	again := apply(t, h, 8, []byte("block A"))
	same, differs := true, false
	for pos := 0; pos < 8; pos++ {
		ca, _ := a.Card(pos)
		cb, _ := b.Card(pos)
		cc, _ := again.Card(pos)
		if !ca.Y.Equal(cc.Y) {
			same = false
		}
		if !ca.Y.Equal(cb.Y) {
			differs = true
		}
	}
	if !same {
		t.Fatal("the same seed sealed two different decks")
	}
	if !differs {
		t.Fatal("two seeds sealed the same deck")
	}
}

func snapshot(t testing.TB, s *Session) []byte {
	t.Helper()
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSessionRefuses(t *testing.T) {
	const n = 6
	ctx := []byte("chain/table/3/0")
	h := newHand(t, ctx, n, 2)
	other := newHand(t, []byte("chain/table/4/0"), n, 2)
	key := func(hh *hand, i int) Key { k, _ := DecodeKey(hh.keys[i]); return k }
	step := func(hh *hand, i int) *Step { st, _ := DecodeStep(hh.steps[i]); return st }

	s, _ := NewSession(ctx, n, 2)
	refuse := func(name string, want error, do func() error) {
		t.Helper()
		before := snapshot(t, s)
		err := do()
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if want != nil && !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
		if !bytes.Equal(before, snapshot(t, s)) {
			t.Fatalf("%s: a refused message changed the session", name)
		}
	}
	addShare := func(slot, pos int, sh Share) func() error {
		return func() error { _, _, err := s.AddShare(slot, pos, sh); return err }
	}

	refuse("shuffle before any key", ErrOutOfOrder, func() error { return s.AddShuffle(0, step(h, 0)) })
	refuse("seal before any shuffle", ErrOutOfOrder, func() error { return s.Seal([]byte("x")) })
	refuse("key from another hand", nil, func() error { return s.AddKey(0, key(other, 0)) })
	refuse("slot out of range", nil, func() error { return s.AddKey(2, key(h, 0)) })
	if err := s.AddKey(0, key(h, 0)); err != nil {
		t.Fatal(err)
	}
	refuse("key twice", ErrDuplicate, func() error { return s.AddKey(0, key(h, 0)) })
	refuse("one key in two slots", nil, func() error { return s.AddKey(1, key(h, 0)) })
	refuse("shuffle before every key", ErrOutOfOrder, func() error { return s.AddShuffle(0, step(h, 0)) })
	if err := s.AddKey(1, key(h, 1)); err != nil {
		t.Fatal(err)
	}

	refuse("second shuffler first", ErrOutOfOrder, func() error { return s.AddShuffle(1, step(h, 1)) })
	refuse("shuffle of the wrong deck", nil, func() error { return s.AddShuffle(0, step(h, 1)) })
	refuse("shuffle from another hand", nil, func() error { return s.AddShuffle(0, step(other, 0)) })
	if err := s.AddShuffle(0, step(h, 0)); err != nil {
		t.Fatal(err)
	}
	refuse("shuffle replayed", ErrDuplicate, func() error { return s.AddShuffle(0, step(h, 0)) })
	refuse("seal before the last shuffle", ErrOutOfOrder, func() error { return s.Seal([]byte("x")) })
	if err := s.AddShuffle(1, step(h, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Card(0); !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("Card before the seal: %v", err)
	}
	// A share made for the unsealed deck's card must not open anything.
	unsealed := ProveShare(Curve, ctx, 0, s.Deck()[0], h.secrets[0])
	refuse("share before the seal", ErrOutOfOrder, addShare(0, 0, unsealed))
	refuse("empty seed", nil, func() error { return s.Seal(nil) })
	if err := s.Seal([]byte("block hash")); err != nil {
		t.Fatal(err)
	}
	refuse("seal twice", ErrDuplicate, func() error { return s.Seal([]byte("another")) })
	refuse("shuffle after the seal", ErrDuplicate, func() error { return s.AddShuffle(1, step(h, 1)) })

	good0, good1 := h.share(t, s, 0, 0), h.share(t, s, 1, 0)
	refuse("share for another position", nil, addShare(0, 1, good0))
	refuse("share in the other shuffler's slot", nil, addShare(1, 0, good0))
	refuse("position out of range", nil, addShare(0, n, good0))
	card0, _ := s.Card(0)
	liar := Curve.Scalar().Pick(Curve.RandomStream())
	refuse("share made with another key", nil, addShare(0, 0, ProveShare(Curve, ctx, 0, card0, liar)))
	if _, opened, err := s.AddShare(0, 0, good0); err != nil || opened {
		t.Fatalf("first share: opened=%v err=%v", opened, err)
	}
	if w := s.Waiting(0); len(w) != 1 || w[0] != 1 {
		t.Fatalf("Waiting(0) = %v, want [1]", w)
	}
	refuse("share replayed while waiting", ErrDuplicate, addShare(0, 0, good0))
	if _, opened, err := s.AddShare(1, 0, good1); err != nil || !opened {
		t.Fatalf("second share: opened=%v err=%v", opened, err)
	}
	refuse("share for an opened position", ErrDuplicate, addShare(1, 0, good1))
}

func TestDecodersRefuse(t *testing.T) {
	_, key := NewKey([]byte("ctx"))
	kb := key.Bytes()
	// A point of order 8, and a point with a small-order part.
	small, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	if _, err := DecodePoint(small); err == nil {
		t.Fatal("a point of order 8 decoded")
	}
	sp := Curve.Point()
	_ = sp.UnmarshalBinary(small)
	mixed := mustBytes(Curve.Point().Add(key.Public, sp))
	if _, err := DecodePoint(mixed); err == nil {
		t.Fatal("a point with a small-order part decoded")
	}
	// The group order itself: a scalar that is not reduced.
	order, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	if _, err := DecodeScalar(order); err == nil {
		t.Fatal("an unreduced scalar decoded")
	}
	if _, err := DecodeScalar(bytes.Repeat([]byte{0xff}, 32)); err == nil {
		t.Fatal("an unreduced scalar decoded")
	}
	if _, err := DecodeKey(kb[:len(kb)-1]); err == nil {
		t.Fatal("a short key decoded")
	}
	if _, err := DecodeKey(append(append([]byte(nil), small...), kb[32:]...)); err == nil {
		t.Fatal("a key with a small-order point decoded")
	}
	if _, err := DecodeShare(append(kb, 0)); err == nil {
		t.Fatal("a long share decoded")
	}

	h := newHand(t, []byte("ctx"), 4, 1)
	good := h.steps[0]
	if _, err := DecodeStep(good); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty":          nil,
		"truncated":      good[:len(good)-1],
		"trailing byte":  append(append([]byte(nil), good...), 0),
		"zero cards":     append([]byte{0, 0}, good[2:]...),
		"too many cards": append([]byte{0xff, 0xff}, good[2:]...),
		"count mismatch": append([]byte{0, 5}, good[2:]...),
	} {
		if _, err := DecodeStep(b); err == nil {
			t.Fatalf("shuffle decoded: %s", name)
		}
	}
	bad := append([]byte(nil), good...)
	copy(bad[2:], small)
	if _, err := DecodeStep(bad); err == nil {
		t.Fatal("a shuffle with a small-order point decoded")
	}
}

func TestUnmarshalSessionRefuses(t *testing.T) {
	h := newHand(t, []byte("chain/table/5/0"), 4, 2)
	s := apply(t, h, 4, []byte("seed"))
	if _, _, err := s.AddShare(0, 1, h.share(t, s, 0, 1)); err != nil {
		t.Fatal(err)
	}
	good := snapshot(t, s)
	if _, err := UnmarshalSession(good[:len(good)-1]); err == nil {
		t.Fatal("truncated session accepted")
	}
	if _, err := UnmarshalSession(append(append([]byte(nil), good...), 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	// Whatever a changed byte decodes to must encode back to the same bytes.
	for i := range good {
		b := append([]byte(nil), good...)
		b[i] ^= 0x01
		if s2, err := UnmarshalSession(b); err == nil {
			if again, _ := s2.MarshalBinary(); !bytes.Equal(again, b) {
				t.Fatalf("byte %d changed: decoded but does not round-trip", i)
			}
		}
	}
}

// A mutated shuffle message must never verify, and must never panic.
func FuzzShuffleMessage(f *testing.F) {
	ctx := []byte("fuzz")
	h := newHand(f, ctx, 4, 1)
	key, _ := DecodeKey(h.keys[0])
	f.Add(h.steps[0])
	f.Fuzz(func(t *testing.T, b []byte) {
		step, err := DecodeStep(b)
		if err != nil {
			return
		}
		s, _ := NewSession(ctx, 4, 1)
		if err := s.AddKey(0, key); err != nil {
			t.Fatal(err)
		}
		if err := s.AddShuffle(0, step); err == nil && !bytes.Equal(b, h.steps[0]) {
			t.Fatalf("a changed shuffle verified")
		}
	})
}

func FuzzUnmarshalSession(f *testing.F) {
	h := newHand(f, []byte("fuzz"), 4, 2)
	s, _ := NewSession(h.ctx, 4, 2)
	f.Add(snapshot(f, s))
	s = apply(f, h, 4, []byte("seed"))
	f.Add(snapshot(f, s))
	_, _, _ = s.AddShare(0, 0, h.share(f, s, 0, 0))
	f.Add(snapshot(f, s))
	_, _, _ = s.AddShare(1, 0, h.share(f, s, 1, 0))
	f.Add(snapshot(f, s))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := UnmarshalSession(b)
		if err != nil {
			return
		}
		if again, _ := s.MarshalBinary(); !bytes.Equal(again, b) {
			t.Fatal("decoded session does not round-trip")
		}
	})
}
