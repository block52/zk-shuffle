package zkshuffle

import (
	"bytes"
	"testing"
)

// Keys written to bytes and read back still prove and verify.
func TestKeysRoundTrip(t *testing.T) {
	keys := small(t)
	var ccs, pk, vk bytes.Buffer
	if err := keys.WriteProver(&ccs, &pk); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Verifier.WriteTo(&vk); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadKeys(&ccs, &pk, &vk)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := NewKeyPair()
	step, err := loaded.Shuffle(kp.Public, NewDeck(loaded.N))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Verify(kp.Public, NewDeck(keys.N), step); err != nil {
		t.Fatalf("a proof from reloaded keys was refused: %v", err)
	}
}
