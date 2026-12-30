package neff

import (
	"encoding/binary"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
)

// Session checks one hand a message at a time. It is what a chain keeps in
// state while a hand runs: each transaction is applied with one call, which
// either verifies and advances the session or returns an error and changes
// nothing.
//
// The order is: every shuffler's key (any order), every shuffler's shuffle (in
// slot order), Seal, then shares. Seal is the chain's own step: it reorders
// the proven deck by a public seed, the hash of the block that starts the
// hand, so that no shuffler, and in particular a lone one, chose the order.
//
// A session knows nothing about clocks, seats or who owns a slot. The caller
// decides who may fill a slot and when one has stalled, and starts a new
// session with a new context for a new attempt.
type Session struct {
	ctx      []byte
	n        int
	keys     []Key
	haveKey  []bool
	joint    kyber.Point
	deck     Deck // the latest proven deck; nil before the first shuffle
	shuffles int
	sealed   bool
	cards    []int      // per position: the opened card, or -1
	shares   [][]*Share // per position, per slot: a verified share waiting for the others
}

var (
	// ErrOutOfOrder means the message is valid in itself but the session is
	// not ready for it.
	ErrOutOfOrder = errors.New("neff: message out of order")
	// ErrDuplicate means the session already holds this message's slot.
	ErrDuplicate = errors.New("neff: already submitted")
)

const maxShufflers = 0xff

// NewSession starts a hand of n cards with the given number of shufflers.
// ctx names the chain, the table, the hand and the attempt; every proof is
// bound to it.
func NewSession(ctx []byte, n, shufflers int) (*Session, error) {
	if n < 2 || n > MaxCards || shufflers <= 0 || shufflers > maxShufflers || len(ctx) > 0xffff {
		return nil, errors.New("neff: session does not fit the encoding")
	}
	s := &Session{
		ctx:     append([]byte(nil), ctx...),
		n:       n,
		keys:    make([]Key, shufflers),
		haveKey: make([]bool, shufflers),
		cards:   make([]int, n),
		shares:  make([][]*Share, n),
	}
	for i := range s.cards {
		s.cards[i] = -1
	}
	return s, nil
}

// Context returns the hand the session is bound to.
func (s *Session) Context() []byte { return append([]byte(nil), s.ctx...) }

// Shufflers is the number of slots.
func (s *Session) Shufflers() int { return len(s.keys) }

func (s *Session) slot(slot int) error {
	if slot < 0 || slot >= len(s.keys) {
		return fmt.Errorf("neff: slot %d of %d", slot, len(s.keys))
	}
	return nil
}

// HasKeys reports whether every shuffler's key is in.
func (s *Session) HasKeys() bool {
	for _, ok := range s.haveKey {
		if !ok {
			return false
		}
	}
	return true
}

// NextShuffler is the slot whose shuffle the session waits for.
func (s *Session) NextShuffler() (slot int, ok bool) {
	if !s.HasKeys() || s.shuffles == len(s.keys) {
		return 0, false
	}
	return s.shuffles, true
}

// Shuffled reports whether every shuffler has shuffled, so the deck can be sealed.
func (s *Session) Shuffled() bool { return s.shuffles == len(s.keys) }

// Sealed reports whether the deck is final and cards can be opened.
func (s *Session) Sealed() bool { return s.sealed }

// JointKey is the key the deck is encrypted to, once every key is in.
func (s *Session) JointKey() (kyber.Point, bool) {
	if !s.HasKeys() {
		return nil, false
	}
	return s.joint.Clone(), true
}

// Deck is the deck the next shuffler must shuffle, or the final deck once sealed.
func (s *Session) Deck() Deck {
	if s.deck == nil {
		return NewDeck(Curve, s.n)
	}
	return append(Deck(nil), s.deck...)
}

// AddKey records a shuffler's key after checking its proof of possession.
func (s *Session) AddKey(slot int, key Key) error {
	if err := s.slot(slot); err != nil {
		return err
	}
	if s.haveKey[slot] {
		return fmt.Errorf("key for slot %d: %w", slot, ErrDuplicate)
	}
	if err := VerifyKey(s.ctx, key); err != nil {
		return err
	}
	last := true
	pubs := []kyber.Point{key.Public}
	for i := range s.keys {
		if i == slot {
			continue
		}
		if !s.haveKey[i] {
			last = false
			continue
		}
		if s.keys[i].Public.Equal(key.Public) {
			return errors.New("neff: key already used by another slot")
		}
		pubs = append(pubs, s.keys[i].Public)
	}
	if last {
		joint := JointKey(Curve, pubs...)
		if err := CheckKey(Curve, joint); err != nil {
			return fmt.Errorf("joint key: %w", err)
		}
		s.joint = joint
	}
	s.keys[slot], s.haveKey[slot] = key, true
	return nil
}

// AddShuffle applies a shuffle after checking its proof against the deck
// before it. Shuffles come in slot order, after every key.
func (s *Session) AddShuffle(slot int, step *Step) error {
	if err := s.slot(slot); err != nil {
		return err
	}
	if slot < s.shuffles {
		return fmt.Errorf("shuffle for slot %d: %w", slot, ErrDuplicate)
	}
	if !s.HasKeys() || slot != s.shuffles {
		return fmt.Errorf("shuffle for slot %d: %w", slot, ErrOutOfOrder)
	}
	if step == nil || len(step.Out) != s.n || len(step.Proof) != ProofSize(s.n) {
		return errors.New("neff: shuffle has the wrong size")
	}
	if err := VerifyShuffle(Curve, s.ctx, s.joint, s.Deck(), step.Out, step.Proof); err != nil {
		return err
	}
	s.deck = append(Deck(nil), step.Out...)
	s.shuffles++
	return nil
}

// Seal fixes the deck: it reorders the last proven deck by a public seed. The
// caller passes a value no shuffler could know when they shuffled, such as the
// hash of the block that starts the hand.
func (s *Session) Seal(seed []byte) error {
	if s.sealed {
		return fmt.Errorf("seal: %w", ErrDuplicate)
	}
	if !s.Shuffled() {
		return fmt.Errorf("seal: %w", ErrOutOfOrder)
	}
	if len(seed) == 0 {
		return errors.New("neff: empty seed")
	}
	s.deck = Permute(s.deck, seed)
	s.sealed = true
	return nil
}

// Card returns the encrypted card at a position of the sealed deck, which is
// what a shuffler makes a share for.
func (s *Session) Card(position int) (Card, error) {
	if !s.sealed {
		return Card{}, fmt.Errorf("card %d: %w", position, ErrOutOfOrder)
	}
	if position < 0 || position >= s.n {
		return Card{}, fmt.Errorf("neff: position %d out of range", position)
	}
	return s.deck[position], nil
}

// Key returns a slot's public key, once it is in.
func (s *Session) Key(slot int) (kyber.Point, bool) {
	if s.slot(slot) != nil || !s.haveKey[slot] {
		return nil, false
	}
	return s.keys[slot].Public.Clone(), true
}

// AddShare records one shuffler's share for a position after checking its
// proof. When the last share for the position arrives the card is opened:
// opened is true and card is its index.
func (s *Session) AddShare(slot, position int, sh Share) (card int, opened bool, err error) {
	if err := s.slot(slot); err != nil {
		return 0, false, err
	}
	if position < 0 || position >= s.n {
		return 0, false, fmt.Errorf("neff: position %d out of range", position)
	}
	if !s.sealed {
		return 0, false, fmt.Errorf("share for position %d: %w", position, ErrOutOfOrder)
	}
	if s.cards[position] >= 0 || (s.shares[position] != nil && s.shares[position][slot] != nil) {
		return 0, false, fmt.Errorf("share for position %d from slot %d: %w", position, slot, ErrDuplicate)
	}
	if err := VerifyShare(Curve, s.ctx, position, s.deck[position], s.keys[slot].Public, sh); err != nil {
		return 0, false, err
	}
	ds := make([]kyber.Point, 0, len(s.keys))
	for i := range s.keys {
		switch {
		case i == slot:
			ds = append(ds, sh.D)
		case s.shares[position] != nil && s.shares[position][i] != nil:
			ds = append(ds, s.shares[position][i].D)
		}
	}
	if len(ds) < len(s.keys) {
		// Still waiting for another shuffler.
		if s.shares[position] == nil {
			s.shares[position] = make([]*Share, len(s.keys))
		}
		s.shares[position][slot] = &sh
		return 0, false, nil
	}
	card, err = Open(Curve, s.deck[position], ds, s.n)
	if err != nil {
		return 0, false, err
	}
	for _, c := range s.cards {
		if c == card {
			return 0, false, fmt.Errorf("neff: card %d opened twice", card)
		}
	}
	s.cards[position] = card
	s.shares[position] = nil
	return card, true, nil
}

// Opened is the card opened at a position, if it has been.
func (s *Session) Opened(position int) (card int, ok bool) {
	if position < 0 || position >= s.n || s.cards[position] < 0 {
		return 0, false
	}
	return s.cards[position], true
}

// Waiting lists the slots that have not sent a share for a position that at
// least one other slot has. The caller uses it to see who is stalling.
func (s *Session) Waiting(position int) []int {
	if position < 0 || position >= s.n || s.shares[position] == nil {
		return nil
	}
	var out []int
	for i, sh := range s.shares[position] {
		if sh == nil {
			out = append(out, i)
		}
	}
	return out
}

const sessionVersion = 1

const (
	posClosed  = 0
	posPending = 1
	posOpened  = 2
)

// MarshalBinary encodes the session for storage between messages.
func (s *Session) MarshalBinary() ([]byte, error) {
	out := []byte{sessionVersion}
	out = binary.BigEndian.AppendUint16(out, uint16(len(s.ctx)))
	out = append(out, s.ctx...)
	out = binary.BigEndian.AppendUint16(out, uint16(s.n))
	out = append(out, byte(len(s.keys)))
	for i := range s.keys {
		if !s.haveKey[i] {
			out = append(out, 0)
			continue
		}
		out = append(append(out, 1), s.keys[i].Bytes()...)
	}
	out = append(out, byte(s.shuffles))
	if s.sealed {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	if s.shuffles > 0 {
		out = append(out, s.deck.Bytes()...)
	}
	for p := 0; p < s.n; p++ {
		switch {
		case s.cards[p] >= 0:
			out = binary.BigEndian.AppendUint16(append(out, posOpened), uint16(s.cards[p]))
		case s.shares[p] != nil:
			out = append(out, posPending)
			for _, sh := range s.shares[p] {
				if sh == nil {
					out = append(out, 0)
					continue
				}
				out = append(append(out, 1), sh.Bytes()...)
			}
		default:
			out = append(out, posClosed)
		}
	}
	return out, nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b) < n {
		r.err = errors.New("neff: session is truncated")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) byte() int {
	if b := r.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (r *reader) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *reader) flag() bool {
	v := r.byte()
	if r.err == nil && v > 1 {
		r.err = errors.New("neff: bad flag")
	}
	return v == 1
}

// UnmarshalSession decodes a session written by MarshalBinary. It validates
// every point and scalar and that the state is one a session can reach. It
// does not re-verify proofs: the bytes are trusted to come from the caller's
// own store.
func UnmarshalSession(b []byte) (*Session, error) {
	r := &reader{b: b}
	if v := r.byte(); r.err == nil && v != sessionVersion {
		return nil, fmt.Errorf("neff: session version %d is not supported", v)
	}
	ctx := r.take(r.u16())
	n := r.u16()
	slots := r.byte()
	if r.err != nil {
		return nil, r.err
	}
	s, err := NewSession(ctx, n, slots)
	if err != nil {
		return nil, err
	}
	var pubs []kyber.Point
	for i := 0; i < slots; i++ {
		if !r.flag() {
			continue
		}
		kb := r.take(KeySize)
		if r.err != nil {
			return nil, r.err
		}
		if s.keys[i], err = DecodeKey(kb); err != nil {
			return nil, err
		}
		s.haveKey[i] = true
		pubs = append(pubs, s.keys[i].Public)
	}
	s.shuffles = r.byte()
	s.sealed = r.flag()
	if r.err != nil {
		return nil, r.err
	}
	if s.shuffles > slots || (s.shuffles > 0 && !s.HasKeys()) || (s.sealed && s.shuffles != slots) {
		return nil, errors.New("neff: session is in a state it could not have reached")
	}
	if s.HasKeys() {
		s.joint = JointKey(Curve, pubs...)
		if err := CheckKey(Curve, s.joint); err != nil {
			return nil, fmt.Errorf("joint key: %w", err)
		}
	}
	if s.shuffles > 0 {
		db := r.take(n * CardSize)
		if r.err != nil {
			return nil, r.err
		}
		if s.deck, err = DecodeDeck(db, n); err != nil {
			return nil, err
		}
	}
	seen := make([]bool, n)
	for p := 0; p < n; p++ {
		state := r.byte()
		if r.err != nil {
			return nil, r.err
		}
		if state != posClosed && !s.sealed {
			return nil, errors.New("neff: session has shares before the deck was sealed")
		}
		switch state {
		case posClosed:
		case posOpened:
			c := r.u16()
			if r.err != nil {
				return nil, r.err
			}
			if c >= n || seen[c] {
				return nil, errors.New("neff: session has a card it could not have opened")
			}
			seen[c] = true
			s.cards[p] = c
		case posPending:
			shares := make([]*Share, slots)
			have := 0
			for i := 0; i < slots; i++ {
				if !r.flag() {
					continue
				}
				sb := r.take(ShareSize)
				if r.err != nil {
					return nil, r.err
				}
				sh, err := DecodeShare(sb)
				if err != nil {
					return nil, err
				}
				shares[i] = &sh
				have++
			}
			if r.err != nil {
				return nil, r.err
			}
			if have == 0 || have == slots {
				return nil, errors.New("neff: session has a position that is neither closed nor opened")
			}
			s.shares[p] = shares
		default:
			return nil, errors.New("neff: bad position state")
		}
	}
	if r.err == nil && len(r.b) != 0 {
		r.err = errors.New("neff: trailing bytes")
	}
	if r.err != nil {
		return nil, r.err
	}
	return s, nil
}
