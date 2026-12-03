package zkshuffle

import (
	"os"
	"strconv"
	"testing"
	"time"
)

// twoShuffles runs the version 1 hand: the button player shuffles, then the
// validator, and each card is opened with both of their shares.
func twoShuffles(t *testing.T, keys *Keys) {
	t.Helper()
	player, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	validator, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pk := JointKey(player.Public, validator.Public)

	deck := NewDeck(keys.N)
	var steps []*Step
	for who, name := range []string{"button player", "validator"} {
		start := time.Now()
		step, err := keys.Shuffle(pk, deck)
		if err != nil {
			t.Fatalf("%s shuffle: %v", name, err)
		}
		proved := time.Since(start)
		start = time.Now()
		if err := keys.Verify(pk, deck, step); err != nil {
			t.Fatalf("%s proof rejected: %v", name, err)
		}
		t.Logf("n=%d %-13s prove %v verify %v", keys.N, name, proved.Round(time.Millisecond), time.Since(start).Round(time.Microsecond))
		_ = who
		steps = append(steps, step)
		deck = step.Out
	}

	// Every card opens to a distinct card of the deck, and together they are all of it.
	seen := map[int]bool{}
	for pos := range deck {
		card, err := OpenCard(deck[pos], []Point{DecryptShare(deck[pos], player.Secret), DecryptShare(deck[pos], validator.Secret)}, keys.N)
		if err != nil {
			t.Fatalf("position %d: %v", pos, err)
		}
		if seen[card] {
			t.Fatalf("card %d dealt twice", card)
		}
		seen[card] = true
	}
	if len(seen) != keys.N {
		t.Fatalf("got %d distinct cards, want %d", len(seen), keys.N)
	}
	// One share alone opens nothing.
	if _, err := OpenCard(deck[0], []Point{DecryptShare(deck[0], player.Secret)}, keys.N); err == nil {
		t.Fatal("a single share opened a card")
	}

	// A tampered deck or a proof for another input is refused.
	bad := &Step{Out: append(Deck(nil), steps[1].Out...), Proof: steps[1].Proof}
	bad.Out[0], bad.Out[1] = bad.Out[1], bad.Out[0]
	if err := keys.Verify(pk, steps[0].Out, bad); err == nil {
		t.Fatal("a swapped output verified")
	}
	if err := keys.Verify(pk, NewDeck(keys.N), steps[1]); err == nil {
		t.Fatal("a proof verified against the wrong input deck")
	}
}

func TestShuffleSmallDeck(t *testing.T) {
	keys, err := Setup(4)
	if err != nil {
		t.Fatal(err)
	}
	twoShuffles(t, keys)
}

// TestShuffleFullDeck runs the 52-card hand and reports the numbers for
// poker-vm#2840. It takes a minute or more: ZK_N=52 go test -run FullDeck -v -timeout 30m
func TestShuffleFullDeck(t *testing.T) {
	n := 0
	if v := os.Getenv("ZK_N"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if n == 0 {
		t.Skip("set ZK_N=52 to run")
	}
	start := time.Now()
	keys, err := Setup(n)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("n=%d constraints %d, compile+setup %v", n, keys.CCS.GetNbConstraints(), time.Since(start).Round(time.Millisecond))
	twoShuffles(t, keys)
}
