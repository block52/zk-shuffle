// Command sweetspot asks how far dealing can move towards "nobody can read
// the deck" before the game slows down or the chain fills up
// (block52/poker-vm#2839).
//
// For each level (who shuffles) it plays a real hand with package neff: real
// keys, real shuffle proofs, real shares, hole-card shares encrypted to each
// player. It measures compute and bytes, then plays a run of hands against a
// simulated chain to see how long players wait.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/block52/zk-shuffle/neff"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/encrypt/ecies"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/group/p256"
)

// level is one answer to "who shuffles".
type level struct {
	name      string
	readers   string // who can read face-down cards
	shufflers func(players int) int
}

var levels = []level{
	{"1. Validator shuffles", "the dealing validator",
		func(int) int { return 1 }},
	{"2. Validator + one player", "nobody, unless those two collude",
		func(int) int { return 2 }},
	{"3. Validator + every player", "nobody, unless all of them collude",
		func(n int) int { return n + 1 }},
}

// measured is what one real hand cost.
type measured struct {
	shufflers                   int
	prove, verify               time.Duration // one shuffle
	share, shareVerify, open    time.Duration // one share, one card
	shuffleBytes, shareBytes    int           // one shuffle message; one public share
	holeShareBytes              int           // one share encrypted to a player
	chainBytes                  int           // whole hand, to showdown
	chainVerify                 time.Duration // whole hand, to showdown
	publicShares, privateShares int
}

func slowest(dst *time.Duration, since time.Time) {
	if d := time.Since(since); d > *dst {
		*dst = d
	}
}

// playHand runs one hand to showdown with k shufflers and n players.
func playHand(s neff.Suite, k, players, shown int) (measured, error) {
	m := measured{shufflers: k}
	ctx := []byte("sweetspot/table-1/hand-1/attempt-0")
	secrets := make([]kyber.Scalar, k)
	pubs := make([]kyber.Point, k)
	for i := range secrets {
		secrets[i] = s.Scalar().Pick(s.RandomStream())
		pubs[i] = s.Point().Mul(secrets[i], nil)
		if err := neff.CheckKey(s, pubs[i]); err != nil {
			return m, err
		}
	}
	h := neff.JointKey(s, pubs...)

	deck := neff.NewDeck(s, 52)
	for i := 0; i < k; i++ {
		t := time.Now()
		out, prf, err := neff.Shuffle(s, ctx, h, deck)
		if err != nil {
			return m, err
		}
		slowest(&m.prove, t)
		t = time.Now()
		if err := neff.VerifyShuffle(s, ctx, h, deck, out, prf); err != nil {
			return m, fmt.Errorf("shuffle %d: %w", i, err)
		}
		slowest(&m.verify, t)
		m.chainVerify += time.Since(t)
		m.shuffleBytes = len(out.Bytes()) + len(prf)
		m.chainBytes += m.shuffleBytes
		deck = out
	}
	// The chain reorders the deck by the start block's hash: no proof, no bytes.
	deck = neff.Permute(deck, []byte("start block hash"))

	seen := map[int]bool{}
	open := func(pos int, private kyber.Scalar, to kyber.Point) error {
		var ds []kyber.Point
		for i := range secrets {
			t := time.Now()
			sh := neff.ProveShare(s, ctx, pos, deck[pos], secrets[i])
			slowest(&m.share, t)
			wire := sh.Bytes()
			if to != nil {
				// A hole card: the share travels encrypted to its player.
				ct, err := ecies.Encrypt(s, to, wire, nil)
				if err != nil {
					return err
				}
				if _, err := ecies.Decrypt(s, private, ct, nil); err != nil {
					return err
				}
				m.holeShareBytes = len(ct)
				m.chainBytes += len(ct)
				m.privateShares++
			} else {
				m.shareBytes = len(wire)
				m.chainBytes += len(wire)
				m.publicShares++
			}
			t = time.Now()
			if err := neff.VerifyShare(s, ctx, pos, deck[pos], pubs[i], sh); err != nil {
				return fmt.Errorf("share %d for position %d: %w", i, pos, err)
			}
			slowest(&m.shareVerify, t)
			if to == nil {
				m.chainVerify += time.Since(t)
			}
			ds = append(ds, sh.D)
		}
		t := time.Now()
		card, err := neff.Open(s, deck[pos], ds, 52)
		if err != nil {
			return err
		}
		slowest(&m.open, t)
		if seen[card] && to != nil {
			return fmt.Errorf("card %d dealt twice", card)
		}
		seen[card] = true
		return nil
	}
	for p := 0; p < players; p++ {
		priv := s.Scalar().Pick(s.RandomStream())
		pub := s.Point().Mul(priv, nil)
		for c := 0; c < 2; c++ {
			if err := open(2*p+c, priv, pub); err != nil {
				return m, err
			}
		}
	}
	for pos := 2 * players; pos < 2*players+5; pos++ { // the board
		if err := open(pos, nil, nil); err != nil {
			return m, err
		}
	}
	for pos := 0; pos < 2*shown; pos++ { // hands shown at showdown
		if err := open(pos, nil, nil); err != nil {
			return m, err
		}
	}
	return m, nil
}

// --- the simulated chain -----------------------------------------------------

type chain struct{ block, net time.Duration }

func (c chain) include(t time.Duration) time.Duration {
	arrive := t + c.net
	n := arrive / c.block
	if arrive%c.block != 0 {
		n++
	}
	return n * c.block
}
func (c chain) seen(t time.Duration) time.Duration { return t + c.net }

// A hand ends before the flop, on the flop, or at showdown. One run of ten.
var mix = []byte("PSPFPSPPFS")

// simulate plays the mix and returns the average length of a hand.
// k is the number of shufflers (0 is today's dealing); direct sends shares
// straight to players as well as to the chain; device is how long the slowest
// shuffler takes to answer (proving a share on a phone, a busy tab).
func simulate(ch chain, m measured, k int, direct bool, think, device time.Duration, players, shown int) time.Duration {
	reveal := func(trigger time.Duration, cards int) (onScreen, onChain time.Duration) {
		if k == 0 {
			return ch.seen(trigger), trigger
		}
		made := ch.seen(trigger) + device + time.Duration(cards)*m.share
		onChain = ch.include(made)
		check := time.Duration(cards*k)*m.shareVerify + time.Duration(cards)*m.open
		if direct {
			return made + ch.net + check, onChain
		}
		return ch.seen(onChain) + check, onChain
	}
	// Decks are shuffled ahead. Each needs k shuffles, one block apart, and
	// decks in progress do not block each other, so once the first is ready a
	// new one is ready every block.
	firstDeck := time.Duration(k) * ch.block
	decksUsed := 0
	deckReady := func() time.Duration { return firstDeck + time.Duration(decksUsed)*ch.block }

	start := firstDeck // the table opens once the first deck is ready
	began := start
	const rounds = 3
	for r := 0; r < rounds; r++ {
		for _, kind := range mix {
			dealAt := start
			if k > 0 {
				if t := deckReady(); t > dealAt {
					dealAt = t
				}
				decksUsed++
			}
			at, chainAt := reveal(dealAt, 2*players)
			streets := map[byte][]int{'P': {}, 'F': {3}, 'S': {3, 1, 1, 2 * shown}}[kind]
			for _, cards := range streets {
				closed := ch.include(at + think)
				if closed < chainAt {
					closed = chainAt
				}
				at, chainAt = reveal(closed, cards)
			}
			if kind != 'S' {
				// The hand ends on a fold: the last action closes it.
				end := ch.include(at + think)
				if end < chainAt {
					end = chainAt
				}
				chainAt = end
			}
			start = chainAt
		}
	}
	return (start - began) / time.Duration(rounds*len(mix))
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }
func kb(n int) string           { return fmt.Sprintf("%.1f KB", float64(n)/1024) }

func main() {
	curve := flag.String("curve", "edwards25519", "edwards25519 or p256")
	players := flag.Int("players", 6, "players at the table")
	think := flag.Duration("think", 15*time.Second, "length of one betting round")
	net := flag.Duration("net", 100*time.Millisecond, "one network hop")
	device := flag.Duration("device", 300*time.Millisecond, "how long the slowest shuffler takes to answer a reveal")
	hands := flag.Int("hands-per-day", 1000, "hands a busy table plays in a day")
	flag.Parse()

	var s neff.Suite = edwards25519.NewBlakeSHA256Ed25519()
	if *curve == "p256" {
		s = p256.NewBlakeSHA256P256()
	}
	const shown = 2

	fmt.Printf("%d players, curve %s. Shuffle proof: Neff's argument (kyber), no trusted setup.\n\n", *players, *curve)
	var ms1 []measured
	for _, lv := range levels {
		m, err := playHand(s, lv.shufflers(*players), *players, shown)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", lv.name, err)
			os.Exit(1)
		}
		ms1 = append(ms1, m)
	}
	m := ms1[0]
	fmt.Printf("Measured on this machine, one thread:\n")
	fmt.Printf("  shuffle: prove %s, check %s, %s on the wire\n", ms(m.prove), ms(m.verify), kb(m.shuffleBytes))
	fmt.Printf("  share:   make %s, check %s, %d bytes public, %d bytes encrypted to a player\n\n",
		ms(m.share), ms(m.shareVerify), m.shareBytes, m.holeShareBytes)

	fmt.Printf("Cost on chain of one hand played to showdown:\n")
	fmt.Printf("  %-30s %10s %12s %12s %14s  %s\n", "", "shufflers", "bytes", "check time", "per day", "who can read face-down cards")
	for i, lv := range levels {
		m := ms1[i]
		fmt.Printf("  %-30s %10d %12s %12s %14s  %s\n", lv.name, m.shufflers, kb(m.chainBytes), ms(m.chainVerify),
			fmt.Sprintf("%.0f MB", float64(m.chainBytes**hands)/1024/1024), lv.readers)
	}
	fmt.Printf("  (per day: one table playing %d hands. Today's dealing: any node can read every card.)\n\n", *hands)

	for _, block := range []time.Duration{5400 * time.Millisecond, 2 * time.Second} {
		ch := chain{block: block, net: *net}
		base := simulate(ch, m, 0, false, *think, 0, *players, shown)
		fmt.Printf("Average hand, blocks every %.1f s, betting rounds of %.0f s, 5 of 10 hands end before the flop, 3 reach showdown:\n",
			block.Seconds(), think.Seconds())
		fmt.Printf("  %-30s %22s %22s %12s\n", "", "shares via the chain", "shares also direct", "can stall")
		fmt.Printf("  %-30s %22s %22s %12s\n", "Today (any node reads cards)", fmt.Sprintf("%.1f s", base.Seconds()), "", "")
		for i, lv := range levels {
			mm := ms1[i]
			via := simulate(ch, mm, mm.shufflers, false, *think, *device, *players, shown)
			dir := simulate(ch, mm, mm.shufflers, true, *think, *device, *players, shown)
			fmt.Printf("  %-30s %22s %22s %12s\n", lv.name,
				fmt.Sprintf("%.1f s (+%.1f)", via.Seconds(), (via-base).Seconds()),
				fmt.Sprintf("%.1f s (+%.1f)", dir.Seconds(), (dir-base).Seconds()),
				parties(mm.shufflers))
		}
		fmt.Println()
	}
	fmt.Println("can stall: every shuffler must answer each reveal, so each one can hold up or void a hand.")
	fmt.Println("Decks are shuffled ahead of the hand, so shuffling adds no wait once the first deck is ready.")
	fmt.Println("The chain is simulated; the cryptography, its timings and its sizes are real.")
}

func parties(n int) string {
	if n == 1 {
		return "1 party"
	}
	return fmt.Sprintf("%d parties", n)
}
