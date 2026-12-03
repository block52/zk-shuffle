package zkshuffle

import (
	"bytes"
	"math/big"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test/unsafekzg"
)

// TestPlonkCompare measures the same circuit under PLONK (universal setup)
// for the design record: ZK_PLONK=52 go test -run PlonkCompare -v -timeout 60m
func TestPlonkCompare(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ZK_PLONK"))
	if n == 0 {
		t.Skip("set ZK_PLONK=52 to run")
	}
	start := time.Now()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, NewShuffleCircuit(n))
	if err != nil {
		t.Fatal(err)
	}
	srs, lag, err := unsafekzg.NewSRS(ccs)
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := plonk.Setup(ccs, srs, lag)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("n=%d plonk constraints %d, compile+srs+setup %v", n, ccs.GetNbConstraints(), time.Since(start).Round(time.Millisecond))

	kp, _ := NewKeyPair()
	in := NewDeck(n)
	perm, _ := randomPerm(n)
	out := make(Deck, n)
	rs := make([]*big.Int, n)
	for j := 0; j < n; j++ {
		rs[j], _ = RandomScalar()
		out[j] = reencrypt(in[perm[j]], kp.Public, rs[j])
	}
	w := publicAssignment(n, kp.Public, in, out)
	for j := 0; j < n; j++ {
		for i := 0; i < n; i++ {
			w.Perm[j][i] = 0
		}
		w.Perm[j][perm[j]] = 1
		w.R[j] = rs[j]
	}
	full, err := frontend.NewWitness(w, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := full.Public()

	var proof plonk.Proof
	for _, procs := range []int{runtime.NumCPU(), 4, 2} {
		runtime.GOMAXPROCS(procs)
		start = time.Now()
		proof, err = plonk.Prove(ccs, pk, full)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("GOMAXPROCS=%d plonk prove %v", procs, time.Since(start).Round(time.Millisecond))
	}
	runtime.GOMAXPROCS(runtime.NumCPU())
	start = time.Now()
	const rounds = 20
	for i := 0; i < rounds; i++ {
		if err := plonk.Verify(proof, vk, pub); err != nil {
			t.Fatal(err)
		}
	}
	verify := time.Since(start) / rounds
	var pb, pkb, vkb bytes.Buffer
	proof.WriteTo(&pb)
	pk.WriteTo(&pkb)
	vk.WriteTo(&vkb)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("n=%d plonk verify %v, proof %d B, proving key %d MB, verifying key %d B, Sys %d MB", n, verify.Round(10*time.Microsecond), pb.Len(), pkb.Len()>>20, vkb.Len(), ms.Sys>>20)
}
