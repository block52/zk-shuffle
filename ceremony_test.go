package zkshuffle

import (
	"bytes"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bn254/mpcsetup"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// ceremony runs a multi-party Groth16 setup the way a real one would go:
// every contribution travels as bytes, each participant builds on the one
// before, and the coordinator checks each link. It returns keys for n cards.
func ceremony(t *testing.T, n, participants int) *Keys {
	t.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewShuffleCircuit(n))
	if err != nil {
		t.Fatal(err)
	}
	domain := ecc.NextPowerOfTwo(uint64(ccs.GetNbConstraints()))
	t.Logf("n=%d constraints %d, domain 2^%d, %d participants", n, ccs.GetNbConstraints(), log2(domain), participants)

	write := func(v io.WriterTo) []byte {
		var b bytes.Buffer
		if _, err := v.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	read := func(v io.ReaderFrom, b []byte) {
		if _, err := v.ReadFrom(bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	}

	// Phase 1: the same for any circuit of this size.
	var start mpcsetup.Phase1
	start.Initialize(domain)
	prev := write(&start)
	var contribute, verify time.Duration
	var phase1 []*mpcsetup.Phase1
	for i := 0; i < participants; i++ {
		// The participant: read the last contribution, add a secret, send it on.
		var mine mpcsetup.Phase1
		read(&mine, prev)
		t0 := time.Now()
		mine.Contribute()
		contribute += time.Since(t0)
		next := write(&mine)

		// The coordinator: check it really builds on the one before.
		var before, after mpcsetup.Phase1
		read(&before, prev)
		read(&after, next)
		t0 = time.Now()
		if err := before.Verify(&after); err != nil {
			t.Fatalf("phase 1 contribution %d refused: %v", i, err)
		}
		verify += time.Since(t0)
		phase1 = append(phase1, &after)
		prev = next
	}
	t.Logf("phase 1: contribution %d MB, contribute %v each, verify %v each",
		len(prev)>>20, (contribute / time.Duration(participants)).Round(time.Millisecond), (verify / time.Duration(participants)).Round(time.Millisecond))
	t0 := time.Now()
	commons, err := mpcsetup.VerifyPhase1(domain, []byte("zk-shuffle dry run: phase 1 beacon"), phase1...)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("phase 1: check the whole chain and seal %v", time.Since(t0).Round(time.Millisecond))

	// Phase 2: specific to this circuit. Any change to the circuit redoes it.
	t0 = time.Now()
	var p2 mpcsetup.Phase2
	p2.Initialize(ccs.(*cs.R1CS), &commons)
	t.Logf("phase 2: prepare for the circuit %v", time.Since(t0).Round(time.Millisecond))
	prev = write(&p2)
	contribute, verify = 0, 0
	var phase2 []*mpcsetup.Phase2
	for i := 0; i < participants; i++ {
		var mine mpcsetup.Phase2
		read(&mine, prev)
		t0 := time.Now()
		mine.Contribute()
		contribute += time.Since(t0)
		next := write(&mine)

		var before, after mpcsetup.Phase2
		read(&before, prev)
		read(&after, next)
		t0 = time.Now()
		if err := before.Verify(&after); err != nil {
			t.Fatalf("phase 2 contribution %d refused: %v", i, err)
		}
		verify += time.Since(t0)
		phase2 = append(phase2, &after)
		prev = next
	}
	t.Logf("phase 2: contribution %d MB, contribute %v each, verify %v each",
		len(prev)>>20, (contribute / time.Duration(participants)).Round(time.Millisecond), (verify / time.Duration(participants)).Round(time.Millisecond))
	t0 = time.Now()
	pk, vk, err := mpcsetup.VerifyPhase2(ccs.(*cs.R1CS), &commons, []byte("zk-shuffle dry run: phase 2 beacon"), phase2...)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("phase 2: check the whole chain and extract keys %v", time.Since(t0).Round(time.Millisecond))
	return &Keys{Verifier: Verifier{N: n, VK: vk}, CCS: constraint.ConstraintSystem(ccs), PK: pk}
}

func log2(x uint64) int {
	n := 0
	for x > 1 {
		x >>= 1
		n++
	}
	return n
}

// Keys from a ceremony prove and verify a whole hand, and a participant who
// does not build on the previous contribution is caught.
//
// It takes a minute and a half, so it is skipped unless asked for:
// ZK_CEREMONY=3 go test -run CeremonySmall -v
func TestCeremonySmall(t *testing.T) {
	if os.Getenv("ZK_CEREMONY") == "" {
		t.Skip("set ZK_CEREMONY=3 to run")
	}
	keys := ceremony(t, 4, 3)
	twoShuffles(t, keys)

	// A cheat: instead of adding to the last contribution, start again from scratch.
	domain := ecc.NextPowerOfTwo(uint64(keys.CCS.GetNbConstraints()))
	var honest, cheat mpcsetup.Phase1
	honest.Initialize(domain)
	honest.Contribute()
	cheat.Initialize(domain)
	cheat.Contribute()
	if err := honest.Verify(&cheat); err == nil {
		t.Fatal("a contribution that ignores the previous one was accepted")
	}
}

// TestCeremonyFullDeck is the dry run for the real thing (poker-vm#2839,
// decision 2): ZK_CEREMONY=3 go test -run CeremonyFullDeck -v -timeout 120m
// The value is the number of participants.
func TestCeremonyFullDeck(t *testing.T) {
	participants, _ := strconv.Atoi(os.Getenv("ZK_CEREMONY"))
	if participants == 0 {
		t.Skip("set ZK_CEREMONY=3 to run")
	}
	start := time.Now()
	keys := ceremony(t, 52, participants)
	t.Logf("whole ceremony %v", time.Since(start).Round(time.Second))
	var vk bytes.Buffer
	keys.Verifier.WriteTo(&vk)
	t.Logf("verifying key %d B", vk.Len())
	twoShuffles(t, keys)
}
