package zkshuffle

import (
	"errors"
	"fmt"
)

// Reveal opens one deck position: one share from every shuffler, in key order.
type Reveal struct {
	Position int
	Shares   []Share
}

// Hand is everything needed to check one hand's shuffle after the fact.
type Hand struct {
	// Context names the hand (chain id, table, hand number). Every key and
	// share proof is bound to it.
	Context []byte
	// Keys are the shufflers in shuffle order (version 1: the button player,
	// then a validator). Keys must be fresh for each hand.
	Keys []SignedKey
	// Steps holds one shuffle per key, each applied to the one before; the
	// first is applied to the plain deck.
	Steps []*Step
	// Reveals are the opened positions (board, shown hands).
	Reveals []Reveal
}

// Opened is a verified card.
type Opened struct{ Position, Card int }

// StepError says which part of a hand failed.
type StepError struct {
	Stage string // "keys", "shuffle" or "reveal"
	Index int    // which key, shuffle or reveal
	Err   error
}

func (e *StepError) Error() string {
	return fmt.Sprintf("zkshuffle: %s %d: %v", e.Stage, e.Index, e.Err)
}
func (e *StepError) Unwrap() error { return e.Err }

// VerifyHand checks the keys, every shuffle and every reveal, and returns the
// opened cards in the order given. It reads no clock, randomness or map order,
// so every node gets the same answer.
func (v *Verifier) VerifyHand(h *Hand) ([]Opened, error) {
	if len(h.Keys) == 0 || len(h.Keys) != len(h.Steps) {
		return nil, &StepError{"keys", 0, fmt.Errorf("%d keys for %d shuffles", len(h.Keys), len(h.Steps))}
	}
	for i := range h.Keys {
		if err := VerifyKey(h.Context, h.Keys[i]); err != nil {
			return nil, &StepError{"keys", i, err}
		}
	}
	pks := make([]Point, len(h.Keys))
	for i := range h.Keys {
		pks[i] = h.Keys[i].Public
	}
	pk := JointKey(pks...)
	if err := checkKey(&pk); err != nil {
		return nil, &StepError{"keys", 0, fmt.Errorf("joint key: %w", err)}
	}

	deck := NewDeck(v.N)
	for i, step := range h.Steps {
		if step == nil {
			return nil, &StepError{"shuffle", i, errors.New("missing")}
		}
		// The input is the plain deck or an output already proven, so it
		// needs no second point check.
		if err := v.verify(pk, deck, step); err != nil {
			return nil, &StepError{"shuffle", i, err}
		}
		deck = step.Out
	}

	opened := make([]Opened, 0, len(h.Reveals))
	seenPos := make([]bool, v.N)
	seenCard := make([]bool, v.N)
	for i, r := range h.Reveals {
		if r.Position < 0 || r.Position >= v.N {
			return nil, &StepError{"reveal", i, fmt.Errorf("position %d out of range", r.Position)}
		}
		if seenPos[r.Position] {
			return nil, &StepError{"reveal", i, fmt.Errorf("position %d revealed twice", r.Position)}
		}
		seenPos[r.Position] = true
		if len(r.Shares) != len(h.Keys) {
			return nil, &StepError{"reveal", i, fmt.Errorf("%d shares for %d keys", len(r.Shares), len(h.Keys))}
		}
		pts := make([]Point, len(r.Shares))
		for j, sh := range r.Shares {
			if err := VerifyShare(h.Context, r.Position, deck[r.Position], h.Keys[j].Public, sh); err != nil {
				return nil, &StepError{"reveal", i, fmt.Errorf("share %d: %w", j, err)}
			}
			pts[j] = sh.Point
		}
		card, err := OpenCard(deck[r.Position], pts, v.N)
		if err != nil {
			return nil, &StepError{"reveal", i, err}
		}
		if seenCard[card] {
			return nil, &StepError{"reveal", i, fmt.Errorf("card %d opened twice", card)}
		}
		seenCard[card] = true
		opened = append(opened, Opened{Position: r.Position, Card: card})
	}
	return opened, nil
}
