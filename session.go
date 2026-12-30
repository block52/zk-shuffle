package zkshuffle

import (
	"errors"
	"fmt"
)

// Session checks one hand a message at a time. It is what a chain keeps in
// state while a hand runs: each transaction (a key, a shuffle, a share) is
// applied with one call, which either verifies and advances the session or
// returns an error and changes nothing.
//
// Verifier.VerifyHand checks a finished hand in one go; a Session that is fed
// the same messages accepts the same hands and opens the same cards.
//
// A session knows nothing about clocks, seats or who may send what. Slots are
// the shufflers in shuffle order (version 1: slot 0 is the player, slot 1 the
// validator). The caller decides who owns a slot, when a slot has stalled, and
// starts a new session, with a new context, for a new attempt.
type Session struct {
	ctx      []byte
	n        int
	keys     []SignedKey
	haveKey  []bool
	joint    Point
	deck     Deck // the latest proven deck; nil before the first shuffle
	shuffles int
	cards    []int      // per position: the opened card, or -1
	shares   [][]*Share // per position, per slot: a verified share waiting for the others
}

var (
	// ErrOutOfOrder means the message is valid in itself but the session is
	// not ready for it: a shuffle before every key, a share before every
	// shuffle, or a shuffle from the wrong slot.
	ErrOutOfOrder = errors.New("zkshuffle: message out of order")
	// ErrDuplicate means the session already holds this message's slot.
	ErrDuplicate = errors.New("zkshuffle: already submitted")
)

const maxShufflers = 0xff

// NewSession starts a hand of n cards with the given number of shufflers.
// ctx names the hand and the attempt; every key and share proof is bound to it.
func NewSession(ctx []byte, n, shufflers int) (*Session, error) {
	if n <= 0 || n > maxCards || shufflers <= 0 || shufflers > maxShufflers || len(ctx) > 0xffff {
		return nil, errors.New("zkshuffle: session does not fit the encoding")
	}
	s := &Session{
		ctx:     append([]byte(nil), ctx...),
		n:       n,
		keys:    make([]SignedKey, shufflers),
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
		return fmt.Errorf("zkshuffle: slot %d of %d", slot, len(s.keys))
	}
	return nil
}

// HasKeys reports whether every shuffler's key is in, so shuffling can start.
func (s *Session) HasKeys() bool {
	for _, ok := range s.haveKey {
		if !ok {
			return false
		}
	}
	return true
}

// NextShuffler is the slot whose shuffle the session waits for. ok is false
// before every key is in and after the last shuffle.
func (s *Session) NextShuffler() (slot int, ok bool) {
	if !s.HasKeys() || s.shuffles == len(s.keys) {
		return 0, false
	}
	return s.shuffles, true
}

// Ready reports whether the deck is fixed: every shuffler has shuffled.
func (s *Session) Ready() bool { return s.shuffles == len(s.keys) }

// JointKey is the key the deck is encrypted to, once every key is in.
func (s *Session) JointKey() (Point, bool) { return s.joint, s.HasKeys() }

// Deck is the deck a shuffler must shuffle next, or the final deck once Ready.
func (s *Session) Deck() Deck {
	if s.deck == nil {
		return NewDeck(s.n)
	}
	return append(Deck(nil), s.deck...)
}

// AddKey records a shuffler's key after checking its proof of possession.
// Keys may arrive in any order.
func (s *Session) AddKey(slot int, key SignedKey) error {
	if err := s.slot(slot); err != nil {
		return err
	}
	if s.haveKey[slot] {
		return fmt.Errorf("key for slot %d: %w", slot, ErrDuplicate)
	}
	if err := VerifyKey(s.ctx, key); err != nil {
		return err
	}
	// Two slots with one key would make the joint key twice a single secret.
	for i := range s.keys {
		if s.haveKey[i] && s.keys[i].Public.Equal(&key.Public) {
			return errors.New("zkshuffle: key already used by another slot")
		}
	}
	last := true
	pks := make([]Point, 0, len(s.keys))
	for i := range s.keys {
		switch {
		case i == slot:
			pks = append(pks, key.Public)
		case s.haveKey[i]:
			pks = append(pks, s.keys[i].Public)
		default:
			last = false
		}
	}
	if last {
		joint := JointKey(pks...)
		if err := checkKey(&joint); err != nil {
			return fmt.Errorf("joint key: %w", err)
		}
		s.joint = joint
	}
	s.keys[slot], s.haveKey[slot] = key, true
	return nil
}

// AddShuffle applies a shuffle after checking its proof against the deck
// before it. Shuffles come in slot order, after every key.
func (s *Session) AddShuffle(v *Verifier, slot int, step *Step) error {
	if err := s.slot(slot); err != nil {
		return err
	}
	if v == nil || v.N != s.n {
		return errors.New("zkshuffle: verifier is for another deck size")
	}
	if slot < s.shuffles {
		return fmt.Errorf("shuffle for slot %d: %w", slot, ErrDuplicate)
	}
	if !s.HasKeys() || slot != s.shuffles {
		return fmt.Errorf("shuffle for slot %d: %w", slot, ErrOutOfOrder)
	}
	// The input is the plain deck or an output already proven, and the joint
	// key was checked when the last key arrived.
	if err := v.verify(s.joint, s.Deck(), step); err != nil {
		return err
	}
	s.deck = append(Deck(nil), step.Out...)
	s.shuffles++
	return nil
}

// AddShare records one shuffler's share for a position of the final deck after
// checking its proof. When the last share for the position arrives the card is
// opened: opened is true and card is its index.
func (s *Session) AddShare(slot, position int, sh Share) (card int, opened bool, err error) {
	if err := s.slot(slot); err != nil {
		return 0, false, err
	}
	if position < 0 || position >= s.n {
		return 0, false, fmt.Errorf("zkshuffle: position %d out of range", position)
	}
	if !s.Ready() {
		return 0, false, fmt.Errorf("share for position %d: %w", position, ErrOutOfOrder)
	}
	if s.cards[position] >= 0 || (s.shares[position] != nil && s.shares[position][slot] != nil) {
		return 0, false, fmt.Errorf("share for position %d from slot %d: %w", position, slot, ErrDuplicate)
	}
	if err := VerifyShare(s.ctx, position, s.deck[position], s.keys[slot].Public, sh); err != nil {
		return 0, false, err
	}
	pts := make([]Point, len(s.keys))
	for i := range s.keys {
		switch {
		case i == slot:
			pts[i] = sh.Point
		case s.shares[position] != nil && s.shares[position][i] != nil:
			pts[i] = s.shares[position][i].Point
		default:
			// Still waiting for another shuffler.
			if s.shares[position] == nil {
				s.shares[position] = make([]*Share, len(s.keys))
			}
			s.shares[position][slot] = &sh
			return 0, false, nil
		}
	}
	card, err = OpenCard(s.deck[position], pts, s.n)
	if err != nil {
		return 0, false, err
	}
	for _, c := range s.cards {
		if c == card {
			return 0, false, fmt.Errorf("zkshuffle: card %d opened twice", card)
		}
	}
	s.cards[position] = card
	s.shares[position] = nil
	return card, true, nil
}

// Card is the opened card at a position, if it has been opened.
func (s *Session) Card(position int) (card int, ok bool) {
	if position < 0 || position >= s.n || s.cards[position] < 0 {
		return 0, false
	}
	return s.cards[position], true
}

// Waiting lists the slots that have not yet sent a share for a position that
// at least one other slot has. The caller uses it to see who is stalling.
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

// Position states in the encoding.
const (
	posClosed  = 0
	posPending = 1
	posOpened  = 2
)

// MarshalBinary encodes the session for storage between messages.
func (s *Session) MarshalBinary() ([]byte, error) {
	out := []byte{sessionVersion}
	out = append(out, u16(len(s.ctx))...)
	out = append(out, s.ctx...)
	out = append(out, u16(s.n)...)
	out = append(out, byte(len(s.keys)))
	for i := range s.keys {
		if !s.haveKey[i] {
			out = append(out, 0)
			continue
		}
		b, err := s.keys[i].MarshalBinary()
		if err != nil {
			return nil, err
		}
		out = append(append(out, 1), b...)
	}
	out = append(out, byte(s.shuffles))
	if s.shuffles > 0 {
		b, _ := s.deck.MarshalBinary()
		out = append(out, b...)
	}
	for p := 0; p < s.n; p++ {
		switch {
		case s.cards[p] >= 0:
			out = append(append(out, posOpened), u16(s.cards[p])...)
		case s.shares[p] != nil:
			out = append(out, posPending)
			for _, sh := range s.shares[p] {
				if sh == nil {
					out = append(out, 0)
					continue
				}
				b, err := sh.MarshalBinary()
				if err != nil {
					return nil, err
				}
				out = append(append(out, 1), b...)
			}
		default:
			out = append(out, posClosed)
		}
	}
	return out, nil
}

func (r *reader) flag() bool {
	b := r.take(1)
	if b == nil {
		return false
	}
	if b[0] > 1 {
		r.err = errors.New("zkshuffle: bad flag")
	}
	return b[0] == 1
}

// UnmarshalSession decodes a session written by MarshalBinary. It validates
// every point and that the state is one a session can reach, but it does not
// re-verify proofs: the bytes are trusted to come from the caller's own store.
func UnmarshalSession(b []byte) (*Session, error) {
	r := &reader{b: b}
	if v := r.take(1); v != nil && v[0] != sessionVersion {
		return nil, fmt.Errorf("zkshuffle: session version %d is not supported", v[0])
	}
	ctx := r.take(r.u16())
	n := r.u16()
	slots := 0
	if v := r.take(1); v != nil {
		slots = int(v[0])
	}
	if r.err != nil {
		return nil, r.err
	}
	s, err := NewSession(ctx, n, slots)
	if err != nil {
		return nil, err
	}
	for i := 0; i < slots && r.err == nil; i++ {
		if r.flag() {
			s.keys[i], s.haveKey[i] = r.signedKey(), true
		}
	}
	if v := r.take(1); v != nil {
		s.shuffles = int(v[0])
	}
	if r.err != nil {
		return nil, r.err
	}
	if s.shuffles > slots || (s.shuffles > 0 && !s.HasKeys()) {
		return nil, errors.New("zkshuffle: session has shuffles it could not have accepted")
	}
	if s.HasKeys() {
		pks := make([]Point, slots)
		for i := range s.keys {
			pks[i] = s.keys[i].Public
		}
		s.joint = JointKey(pks...)
		if err := checkKey(&s.joint); err != nil {
			return nil, fmt.Errorf("joint key: %w", err)
		}
	}
	if s.shuffles > 0 {
		s.deck = r.deck(n)
	}
	seen := make([]bool, n)
	for p := 0; p < n && r.err == nil; p++ {
		st := r.take(1)
		if st == nil {
			break
		}
		switch st[0] {
		case posClosed:
		case posOpened:
			c := r.u16()
			if r.err == nil && (c >= n || seen[c]) {
				return nil, errors.New("zkshuffle: session has a card it could not have opened")
			}
			if r.err == nil {
				seen[c] = true
				s.cards[p] = c
			}
		case posPending:
			shares := make([]*Share, slots)
			have := 0
			for i := 0; i < slots && r.err == nil; i++ {
				if r.flag() {
					sh := r.share()
					shares[i] = &sh
					have++
				}
			}
			if r.err == nil && (have == 0 || have == slots) {
				return nil, errors.New("zkshuffle: session has a position that is neither closed nor opened")
			}
			s.shares[p] = shares
		default:
			return nil, errors.New("zkshuffle: bad position state")
		}
		if st[0] != posClosed && !s.Ready() {
			return nil, errors.New("zkshuffle: session has shares before the deck was fixed")
		}
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return s, nil
}
