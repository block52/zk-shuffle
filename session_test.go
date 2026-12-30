package zkshuffle

import (
	"bytes"
	"errors"
	"testing"
)

// feed applies a whole hand to a fresh session, one message at a time, with
// the session stored and reloaded between messages as a chain would.
func feed(t *testing.T, v *Verifier, h *Hand) (*Session, []Opened) {
	t.Helper()
	s, err := NewSession(h.Context, v.N, len(h.Keys))
	if err != nil {
		t.Fatal(err)
	}
	reload := func() {
		t.Helper()
		b, err := s.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if s, err = UnmarshalSession(b); err != nil {
			t.Fatalf("reload: %v", err)
		}
		again, _ := s.MarshalBinary()
		if !bytes.Equal(b, again) {
			t.Fatal("a reloaded session encodes differently")
		}
	}
	// Keys in reverse order: they may arrive in any order.
	for i := len(h.Keys) - 1; i >= 0; i-- {
		if err := s.AddKey(i, h.Keys[i]); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		reload()
	}
	for i, step := range h.Steps {
		if slot, ok := s.NextShuffler(); !ok || slot != i {
			t.Fatalf("next shuffler = %d %v, want %d", slot, ok, i)
		}
		if err := s.AddShuffle(v, i, step); err != nil {
			t.Fatalf("shuffle %d: %v", i, err)
		}
		reload()
	}
	if !s.Ready() {
		t.Fatal("not ready after every shuffle")
	}
	var opened []Opened
	for _, rv := range h.Reveals {
		for slot, sh := range rv.Shares {
			card, ok, err := s.AddShare(slot, rv.Position, sh)
			if err != nil {
				t.Fatalf("share %d for position %d: %v", slot, rv.Position, err)
			}
			if ok != (slot == len(rv.Shares)-1) {
				t.Fatalf("position %d opened=%v after share %d", rv.Position, ok, slot)
			}
			if ok {
				opened = append(opened, Opened{rv.Position, card})
			}
			reload()
		}
	}
	return s, opened
}

// A session fed a hand message by message opens exactly what VerifyHand opens.
func TestSessionMatchesVerifyHand(t *testing.T) {
	keys := small(t)
	h, _ := playHand(t, keys, []byte("chain/table/7/0"), []int{2, 0, 3})
	want, err := keys.VerifyHand(h)
	if err != nil {
		t.Fatal(err)
	}
	s, got := feed(t, &keys.Verifier, h)
	if len(got) != len(want) {
		t.Fatalf("opened %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("opened %v, want %v", got, want)
		}
		if c, ok := s.Card(want[i].Position); !ok || c != want[i].Card {
			t.Fatalf("Card(%d) = %d %v", want[i].Position, c, ok)
		}
	}
	if _, ok := s.Card(1); ok {
		t.Fatal("position 1 was never revealed")
	}
}

// snapshot is the session's bytes, to show a refused message changed nothing.
func snapshot(t *testing.T, s *Session) []byte {
	t.Helper()
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSessionRefuses(t *testing.T) {
	keys := small(t)
	v := &keys.Verifier
	ctx := []byte("chain/table/8/0")
	h, kps := playHand(t, keys, ctx, []int{0, 1})
	other, _ := playHand(t, keys, []byte("chain/table/9/0"), []int{0})

	s, _ := NewSession(ctx, v.N, 2)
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
	share := func(slot, pos int, sh Share) func() error {
		return func() error { _, _, err := s.AddShare(slot, pos, sh); return err }
	}

	// Keys.
	refuse("shuffle before any key", ErrOutOfOrder, func() error { return s.AddShuffle(v, 0, h.Steps[0]) })
	refuse("key from another hand", nil, func() error { return s.AddKey(0, other.Keys[0]) })
	refuse("slot out of range", nil, func() error { return s.AddKey(2, h.Keys[0]) })
	if err := s.AddKey(0, h.Keys[0]); err != nil {
		t.Fatal(err)
	}
	refuse("key twice", ErrDuplicate, func() error { return s.AddKey(0, h.Keys[0]) })
	refuse("one key in two slots", nil, func() error { return s.AddKey(1, h.Keys[0]) })
	refuse("shuffle before every key", ErrOutOfOrder, func() error { return s.AddShuffle(v, 0, h.Steps[0]) })
	if err := s.AddKey(1, h.Keys[1]); err != nil {
		t.Fatal(err)
	}

	// Shuffles.
	refuse("second shuffler first", ErrOutOfOrder, func() error { return s.AddShuffle(v, 1, h.Steps[1]) })
	refuse("shuffle of the wrong deck", nil, func() error { return s.AddShuffle(v, 0, h.Steps[1]) })
	refuse("shuffle from another hand", nil, func() error { return s.AddShuffle(v, 0, other.Steps[0]) })
	refuse("share before the deck is fixed", ErrOutOfOrder, share(0, 0, h.Reveals[0].Shares[0]))
	if err := s.AddShuffle(v, 0, h.Steps[0]); err != nil {
		t.Fatal(err)
	}
	refuse("shuffle replayed", ErrDuplicate, func() error { return s.AddShuffle(v, 0, h.Steps[0]) })
	refuse("share before the last shuffle", ErrOutOfOrder, share(0, 0, h.Reveals[0].Shares[0]))
	if err := s.AddShuffle(v, 1, h.Steps[1]); err != nil {
		t.Fatal(err)
	}
	refuse("a third shuffle", ErrDuplicate, func() error { return s.AddShuffle(v, 1, h.Steps[1]) })

	// Shares.
	refuse("share for another position", nil, share(0, 1, h.Reveals[0].Shares[0]))
	refuse("share from the other shuffler's slot", nil, share(1, 0, h.Reveals[0].Shares[0]))
	refuse("position out of range", nil, share(0, v.N, h.Reveals[0].Shares[0]))
	wrongKey, _ := NewKeyPair()
	forged, err := ProveShare(ctx, 0, s.Deck()[0], wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	refuse("share made with another key", nil, share(0, 0, forged))
	if _, opened, err := s.AddShare(0, 0, h.Reveals[0].Shares[0]); err != nil || opened {
		t.Fatalf("first share: opened=%v err=%v", opened, err)
	}
	if w := s.Waiting(0); len(w) != 1 || w[0] != 1 {
		t.Fatalf("Waiting(0) = %v, want [1]", w)
	}
	refuse("share replayed while waiting", ErrDuplicate, share(0, 0, h.Reveals[0].Shares[0]))
	if _, opened, err := s.AddShare(1, 0, h.Reveals[0].Shares[1]); err != nil || !opened {
		t.Fatalf("second share: opened=%v err=%v", opened, err)
	}
	refuse("share for an opened position", ErrDuplicate, share(1, 0, h.Reveals[0].Shares[1]))
	if w := s.Waiting(0); w != nil {
		t.Fatalf("Waiting(0) = %v after opening", w)
	}
	_ = kps
}

func TestUnmarshalSessionRefusesImpossibleStates(t *testing.T) {
	keys := small(t)
	h, _ := playHand(t, keys, []byte("chain/table/10/0"), []int{0})
	s, _ := feed(t, &keys.Verifier, h)
	good := snapshot(t, s)

	if _, err := UnmarshalSession(append(append([]byte(nil), good...), 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	if _, err := UnmarshalSession(good[:len(good)-1]); err == nil {
		t.Fatal("truncated session accepted")
	}
	bad := append([]byte(nil), good...)
	bad[0] = 9
	if _, err := UnmarshalSession(bad); err == nil {
		t.Fatal("unknown version accepted")
	}
	for i := range good {
		b := append([]byte(nil), good...)
		b[i] ^= 0xff
		if s2, err := UnmarshalSession(b); err == nil {
			// Whatever decodes must encode back to the same bytes.
			again, err := s2.MarshalBinary()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatalf("byte %d flipped: decoded but does not round-trip", i)
			}
		}
	}
}

func FuzzUnmarshalSession(f *testing.F) {
	keys, err := Setup(4)
	if err != nil {
		f.Fatal(err)
	}
	t := &testing.T{}
	h, _ := playHand(t, keys, []byte("fuzz"), []int{0, 1})
	s, _ := NewSession(h.Context, keys.N, 2)
	add := func() {
		if b, err := s.MarshalBinary(); err == nil {
			f.Add(b)
		}
	}
	add()
	_ = s.AddKey(0, h.Keys[0])
	_ = s.AddKey(1, h.Keys[1])
	add()
	_ = s.AddShuffle(&keys.Verifier, 0, h.Steps[0])
	_ = s.AddShuffle(&keys.Verifier, 1, h.Steps[1])
	add()
	_, _, _ = s.AddShare(0, 0, h.Reveals[0].Shares[0])
	add()
	_, _, _ = s.AddShare(1, 0, h.Reveals[0].Shares[1])
	add()
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := UnmarshalSession(b)
		if err != nil {
			return
		}
		again, err := s.MarshalBinary()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("decoded session does not round-trip")
		}
	})
}
