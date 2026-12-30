// Command zkpoc is a proof of concept for the timing of a zero-knowledge
// shuffled hand (block52/poker-vm#2839).
//
// It plays real hands: real keys, real Groth16 shuffle proofs, real shares,
// all checked through a Session as a chain would check them. Only the chain is
// simulated: a transaction is included in the first block after it is sent,
// and blocks come at a fixed interval. The time each step takes to compute is
// measured on this machine and added to the simulated clock.
//
// It answers one question: how long do players wait for cards, compared with
// today's dealing, and how much of that wait does shuffling the next hand
// early remove?
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	zk "github.com/block52/zk-shuffle"
	"github.com/consensys/gnark/logger"
)

type mode int

const (
	today     mode = iota // trusted dealer: cards come with the block that needs them
	naive                 // shuffle when the hand starts; shares through the chain
	pipelined             // next hand's deck shuffled during this hand; shares through the chain
	relayed               // pipelined, and shares also sent straight to the players
)

func (m mode) String() string {
	return [...]string{
		"Today (trusted dealer)",
		"ZK, shuffle at hand start",
		"ZK, deck shuffled one hand ahead",
		"ZK, one hand ahead + shares sent direct",
	}[m]
}

// chain is the simulated clock.
type chain struct {
	block time.Duration // block interval
	net   time.Duration // one network hop
}

// include is the time of the block that carries a transaction sent at t.
func (c chain) include(t time.Duration) time.Duration {
	arrive := t + c.net
	n := arrive / c.block
	if arrive%c.block != 0 {
		n++
	}
	return n * c.block
}

// seen is when a client has a block made at t.
func (c chain) seen(t time.Duration) time.Duration { return t + c.net }

// costs are compute times measured while the hands were played.
type costs struct {
	key, shuffle, share, open  time.Duration // per item, the slowest seen
	verifyShuffle, verifyShare time.Duration
}

func (c *costs) max(dst *time.Duration, d time.Duration) {
	if d > *dst {
		*dst = d
	}
}

const (
	players   = 6
	holeCards = 2 * players
	shown     = 2 // hands shown at showdown
)

// playHand runs the cryptography of one hand and returns nothing but an
// error: its purpose is to prove the flow works and to measure it.
func playHand(keys *zk.Keys, hand int, c *costs) error {
	ctx := []byte(fmt.Sprintf("zkpoc/table-1/hand-%d/attempt-0", hand))
	s, err := zk.NewSession(ctx, keys.N, 2)
	if err != nil {
		return err
	}
	var kps [2]zk.KeyPair
	for slot := range kps {
		t := time.Now()
		kp, err := zk.NewKeyPair()
		if err != nil {
			return err
		}
		sk, err := zk.ProveKey(ctx, kp)
		if err != nil {
			return err
		}
		c.max(&c.key, time.Since(t))
		kps[slot] = kp
		if err := s.AddKey(slot, sk); err != nil {
			return fmt.Errorf("key %d: %w", slot, err)
		}
	}
	pk, _ := s.JointKey()
	for slot := range kps {
		t := time.Now()
		step, err := keys.Shuffle(pk, s.Deck())
		if err != nil {
			return err
		}
		c.max(&c.shuffle, time.Since(t))
		// Over the wire and back, as the chain would receive it.
		b, err := step.MarshalBinary()
		if err != nil {
			return err
		}
		t = time.Now()
		got, err := zk.UnmarshalStep(b)
		if err != nil {
			return err
		}
		if err := s.AddShuffle(&keys.Verifier, slot, got); err != nil {
			return fmt.Errorf("shuffle %d: %w", slot, err)
		}
		c.max(&c.verifyShuffle, time.Since(t))
	}
	deck := s.Deck()
	seen := map[int]bool{}

	// Hole cards: shares go to one player, who checks and opens them alone.
	for pos := 0; pos < holeCards; pos++ {
		var pts []zk.Point
		for slot, kp := range kps {
			t := time.Now()
			sh, err := zk.ProveShare(ctx, pos, deck[pos], kp)
			if err != nil {
				return err
			}
			c.max(&c.share, time.Since(t))
			t = time.Now()
			if err := zk.VerifyShare(ctx, pos, deck[pos], kp.Public, sh); err != nil {
				return fmt.Errorf("hole share %d/%d: %w", pos, slot, err)
			}
			c.max(&c.verifyShare, time.Since(t))
			pts = append(pts, sh.Point)
		}
		t := time.Now()
		card, err := zk.OpenCard(deck[pos], pts, keys.N)
		if err != nil {
			return err
		}
		c.max(&c.open, time.Since(t))
		if seen[card] {
			return fmt.Errorf("card %d dealt twice", card)
		}
		seen[card] = true
	}
	// Board, then the shown hands: public, opened by the chain's session.
	public := []int{holeCards, holeCards + 1, holeCards + 2, holeCards + 3, holeCards + 4}
	for i := 0; i < 2*shown; i++ {
		public = append(public, i)
	}
	for _, pos := range public {
		for slot, kp := range kps {
			sh, err := zk.ProveShare(ctx, pos, deck[pos], kp)
			if err != nil {
				return err
			}
			card, opened, err := s.AddShare(slot, pos, sh)
			if err != nil {
				return fmt.Errorf("share %d/%d: %w", pos, slot, err)
			}
			if opened && pos >= holeCards {
				if seen[card] {
					return fmt.Errorf("card %d dealt twice", card)
				}
				seen[card] = true
			}
		}
	}
	return nil
}

// result is one mode's simulated timing, averaged over the hands played.
type result struct {
	toHole   time.Duration // hand start to hole cards on screen
	toBoard  time.Duration // betting round closed to its cards on screen
	handTime time.Duration // hand start to the next hand's start
}

func simulate(m mode, ch chain, c costs, think time.Duration, hands int) result {
	// Work each shuffler does for a reveal: prove the shares, then the player
	// checks and opens. Both shufflers work at once.
	reveal := func(trigger time.Duration, cards int) (onScreen, onChain time.Duration) {
		if m == today {
			return ch.seen(trigger), trigger
		}
		made := ch.seen(trigger) + time.Duration(cards)*c.share
		onChain = ch.include(made)
		check := time.Duration(cards) * (2*c.verifyShare + c.open)
		if m == relayed {
			return made + ch.net + check, onChain
		}
		return ch.seen(onChain) + check, onChain
	}
	// Keys, shuffle 1, shuffle 2: three messages, each needing the one before.
	prepare := func(from time.Duration) time.Duration {
		keysIn := ch.include(ch.seen(from) + c.key)
		first := ch.include(ch.seen(keysIn) + c.shuffle)
		return ch.include(ch.seen(first) + c.shuffle)
	}

	var sum result
	start := time.Duration(0)
	deckReady := time.Duration(0) // for the first hand, shuffled before the table opened
	for h := 0; h < hands; h++ {
		dealAt := start
		switch m {
		case naive:
			dealAt = prepare(start)
		case pipelined, relayed:
			if deckReady > dealAt {
				dealAt = deckReady
			}
			deckReady = prepare(start) // the next hand's deck, made during this hand
		}
		hole, onChain := reveal(dealAt, holeCards)
		sum.toHole += hole - start

		at, chainAt := hole, onChain
		// Flop, turn, river, showdown: a betting round, then cards.
		for _, cards := range []int{3, 1, 1, 2 * shown} {
			// The closing action is sent after the cards are on screen and a
			// round of thinking. It cannot be in a block before the cards are.
			closed := ch.include(at + think)
			if closed < chainAt {
				closed = chainAt
			}
			at, chainAt = reveal(closed, cards)
			sum.toBoard += at - closed
		}
		start = chainAt // the showdown is on chain: the next hand starts
	}
	sum.handTime = start / time.Duration(hands)
	sum.toHole /= time.Duration(hands)
	sum.toBoard /= time.Duration(4 * hands)
	return sum
}

func secs(d time.Duration) string { return fmt.Sprintf("%.1f s", d.Seconds()) }

func main() {
	hands := flag.Int("hands", 3, "hands to play")
	think := flag.Duration("think", 15*time.Second, "length of one betting round")
	net := flag.Duration("net", 100*time.Millisecond, "one network hop")
	flag.Parse()
	logger.Disable()

	fmt.Printf("Setting up the 52-card circuit (single-party setup, for measuring only)...\n")
	t := time.Now()
	keys, err := zk.Setup(52)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("done in %s\n\n", secs(time.Since(t)))

	var c costs
	for h := 1; h <= *hands; h++ {
		t := time.Now()
		if err := playHand(keys, h, &c); err != nil {
			fmt.Fprintf(os.Stderr, "hand %d: %v\n", h, err)
			os.Exit(1)
		}
		fmt.Printf("hand %d: %d players, 2 shuffles, %d hole cards, 5 board cards, %d shown hands: verified (%s of compute)\n",
			h, players, holeCards, shown, secs(time.Since(t)))
	}
	fmt.Printf("\nMeasured on this machine (slowest seen):\n")
	fmt.Printf("  prove a shuffle %s, check it %d ms; make a share %.1f ms, check it %.1f ms; open a card %.1f ms\n\n",
		secs(c.shuffle), c.verifyShuffle.Milliseconds(),
		float64(c.share.Microseconds())/1000, float64(c.verifyShare.Microseconds())/1000, float64(c.open.Microseconds())/1000)

	for _, block := range []time.Duration{5400 * time.Millisecond, 2 * time.Second, time.Second} {
		ch := chain{block: block, net: *net}
		fmt.Printf("Blocks every %s, betting rounds of %s, %d hands:\n", secs(block), secs(*think), *hands)
		fmt.Printf("  %-42s %12s %14s %12s %10s\n", "", "hole cards", "board cards", "whole hand", "vs today")
		base := simulate(today, ch, c, *think, *hands)
		for _, m := range []mode{today, naive, pipelined, relayed} {
			r := simulate(m, ch, c, *think, *hands)
			fmt.Printf("  %-42s %12s %14s %12s %10s\n", m, secs(r.toHole), secs(r.toBoard), secs(r.handTime),
				fmt.Sprintf("+%.1f s", (r.handTime-base.handTime).Seconds()))
		}
		fmt.Println()
	}
	fmt.Println("hole cards: hand start to cards on screen. board cards: betting round closed to cards on screen (average).")
	fmt.Println("\"shares sent direct\" assumes a player's next action lands in the same block as the shares it")
	fmt.Println("follows, after them. If it does not, add one block to that betting round.")
	fmt.Println("The chain is simulated; the cryptography and its timings are real.")
}
