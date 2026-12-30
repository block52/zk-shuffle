package neff

import (
	"encoding/hex"
	"fmt"
	"sort"
	"testing"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/group/p256"
)

func suites() map[string]Suite {
	return map[string]Suite{
		"edwards25519": edwards25519.NewBlakeSHA256Ed25519(),
		"p256":         p256.NewBlakeSHA256P256(),
	}
}

type party struct {
	secret kyber.Scalar
	pub    kyber.Point
}

func parties(s Suite, n int) ([]party, kyber.Point) {
	ps := make([]party, n)
	var pubs []kyber.Point
	for i := range ps {
		x := s.Scalar().Pick(s.RandomStream())
		ps[i] = party{x, s.Point().Mul(x, nil)}
		pubs = append(pubs, ps[i].pub)
	}
	return ps, JointKey(s, pubs...)
}

// A full hand with 1, 2 and 4 shufflers: every shuffle verifies, the chain's
// public permutation is applied, and the 52 positions open 52 different cards.
func TestHand(t *testing.T) {
	for name, s := range suites() {
		for _, k := range []int{1, 2, 4} {
			t.Run(fmt.Sprintf("%s/%d shufflers", name, k), func(t *testing.T) {
				ctx := []byte("table/hand/0")
				ps, h := parties(s, k)
				deck := NewDeck(s, 52)
				for range ps {
					out, prf, err := Shuffle(s, ctx, h, deck)
					if err != nil {
						t.Fatal(err)
					}
					if err := VerifyShuffle(s, ctx, h, deck, out, prf); err != nil {
						t.Fatalf("honest shuffle refused: %v", err)
					}
					deck = out
				}
				deck = Permute(deck, []byte("block hash"))
				var cards []int
				for pos := range deck {
					var ds []kyber.Point
					for _, p := range ps {
						sh := ProveShare(s, ctx, pos, deck[pos], p.secret)
						if err := VerifyShare(s, ctx, pos, deck[pos], p.pub, sh); err != nil {
							t.Fatalf("honest share refused: %v", err)
						}
						ds = append(ds, sh.D)
					}
					c, err := Open(s, deck[pos], ds, 52)
					if err != nil {
						t.Fatal(err)
					}
					cards = append(cards, c)
				}
				sort.Ints(cards)
				for i, c := range cards {
					if c != i {
						t.Fatalf("opened cards are not a full deck: %v", cards)
					}
				}
			})
		}
	}
}

func TestShuffleRefusals(t *testing.T) {
	for name, s := range suites() {
		t.Run(name, func(t *testing.T) {
			ctx := []byte("table/hand/0")
			_, h := parties(s, 1)
			in := NewDeck(s, 8)
			out, prf, err := Shuffle(s, ctx, h, in)
			if err != nil {
				t.Fatal(err)
			}
			refused := func(what string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: accepted", what)
				}
			}
			// The proof is bound to the hand, the key and both decks.
			refused("another hand", VerifyShuffle(s, []byte("table/hand/1"), h, in, out, prf))
			_, h2 := parties(s, 1)
			refused("another key", VerifyShuffle(s, ctx, h2, in, out, prf))
			swapped := append(Deck(nil), out...)
			swapped[0], swapped[1] = swapped[1], swapped[0]
			refused("output reordered", VerifyShuffle(s, ctx, h, in, swapped, prf))
			dup := append(Deck(nil), out...)
			dup[1] = dup[0]
			refused("a card duplicated", VerifyShuffle(s, ctx, h, in, dup, prf))
			other := append(Deck(nil), in...)
			other[0], other[1] = other[1], other[0]
			refused("another input deck", VerifyShuffle(s, ctx, h, other, out, prf))
			refused("truncated proof", VerifyShuffle(s, ctx, h, in, out, prf[:len(prf)-1]))
			refused("empty proof", VerifyShuffle(s, ctx, h, in, out, nil))
			bad := append([]byte(nil), prf...)
			bad[len(bad)/2] ^= 1
			refused("a flipped bit", VerifyShuffle(s, ctx, h, in, out, bad))
			// A replaced card that is not a re-encryption of any input card.
			forged := append(Deck(nil), out...)
			forged[0] = Card{X: s.Point().Null(), Y: cardPoint(s, 0)}
			refused("a planted card", VerifyShuffle(s, ctx, h, in, forged, prf))
		})
	}
}

func TestShareRefusals(t *testing.T) {
	for name, s := range suites() {
		t.Run(name, func(t *testing.T) {
			ctx := []byte("table/hand/0")
			ps, h := parties(s, 1)
			deck, _, err := Shuffle(s, ctx, h, NewDeck(s, 4))
			if err != nil {
				t.Fatal(err)
			}
			sh := ProveShare(s, ctx, 2, deck[2], ps[0].secret)
			if err := VerifyShare(s, ctx, 2, deck[2], ps[0].pub, sh); err != nil {
				t.Fatal(err)
			}
			if VerifyShare(s, ctx, 3, deck[2], ps[0].pub, sh) == nil {
				t.Fatal("share accepted for another position")
			}
			if VerifyShare(s, ctx, 2, deck[3], ps[0].pub, sh) == nil {
				t.Fatal("share accepted for another card")
			}
			if VerifyShare(s, []byte("table/hand/1"), 2, deck[2], ps[0].pub, sh) == nil {
				t.Fatal("share accepted for another hand")
			}
			liar := s.Scalar().Pick(s.RandomStream())
			if VerifyShare(s, ctx, 2, deck[2], ps[0].pub, ProveShare(s, ctx, 2, deck[2], liar)) == nil {
				t.Fatal("share made with another key accepted")
			}
			wrong := sh
			wrong.D = s.Point().Add(sh.D, s.Point().Base())
			if VerifyShare(s, ctx, 2, deck[2], ps[0].pub, wrong) == nil {
				t.Fatal("altered share accepted")
			}
		})
	}
}

// kyber decodes points outside the prime-order subgroup; CheckPoint must not
// let them through.
func TestCheckPointRefusesSmallOrder(t *testing.T) {
	s := edwards25519.NewBlakeSHA256Ed25519()
	// A point of order 8 on edwards25519.
	b, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	small := s.Point()
	if err := small.UnmarshalBinary(b); err != nil {
		t.Fatalf("kyber refused the point itself: %v", err)
	}
	if CheckPoint(s, small) == nil {
		t.Fatal("a point of order 8 passed")
	}
	mixed := s.Point().Add(s.Point().Base(), small)
	if CheckPoint(s, mixed) == nil {
		t.Fatal("a point with a small-order part passed")
	}
	if err := CheckPoint(s, s.Point().Base()); err != nil {
		t.Fatal(err)
	}
	if CheckKey(s, s.Point().Null()) == nil {
		t.Fatal("the identity passed as a key")
	}
	// A shuffle whose output carries such a point is refused.
	_, h := parties(s, 1)
	in := NewDeck(s, 4)
	out, prf, _ := Shuffle(s, []byte("ctx"), h, in)
	out[0].X = s.Point().Add(out[0].X, small)
	if VerifyShuffle(s, []byte("ctx"), h, in, out, prf) == nil {
		t.Fatal("a deck with a small-order part passed")
	}
}

func TestPermute(t *testing.T) {
	s := edwards25519.NewBlakeSHA256Ed25519()
	d := NewDeck(s, 52)
	a, b := Permute(d, []byte("seed 1")), Permute(d, []byte("seed 1"))
	c := Permute(d, []byte("seed 2"))
	same, moved := true, 0
	for i := range d {
		if !a[i].Y.Equal(b[i].Y) {
			t.Fatal("the same seed gave two orders")
		}
		if !a[i].Y.Equal(c[i].Y) {
			same = false
		}
		if !a[i].Y.Equal(d[i].Y) {
			moved++
		}
	}
	if same || moved < 40 {
		t.Fatalf("permutation looks wrong: same=%v moved=%d", same, moved)
	}
	seen := map[string]bool{}
	for _, card := range a {
		seen[card.Y.String()] = true
	}
	if len(seen) != 52 {
		t.Fatalf("%d distinct cards after permuting", len(seen))
	}
}
