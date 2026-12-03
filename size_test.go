package zkshuffle

import (
	"bytes"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestSizes reports proof and key sizes and memory: ZK_SIZES=52 go test -run Sizes -v
func TestSizes(t *testing.T) {
	v := os.Getenv("ZK_SIZES")
	if v == "" {
		t.Skip("set ZK_SIZES=52 to run")
	}
	n, _ := strconv.Atoi(v)
	keys, err := Setup(n)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := NewKeyPair()
	step, err := keys.Shuffle(kp.Public, NewDeck(n))
	if err != nil {
		t.Fatal(err)
	}
	var pb, pkb, vkb bytes.Buffer
	step.Proof.WriteRawTo(&pb)
	keys.PK.WriteRawTo(&pkb)
	keys.VK.WriteRawTo(&vkb)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("n=%d proof %d B, proving key %d MB, verifying key %d B, heap peak (Sys) %d MB", n, pb.Len(), pkb.Len()>>20, vkb.Len(), ms.Sys>>20)
	for _, procs := range []int{1, 2, 4} {
		runtime.GOMAXPROCS(procs)
		start := time.Now()
		if _, err := keys.Shuffle(kp.Public, NewDeck(n)); err != nil {
			t.Fatal(err)
		}
		t.Logf("GOMAXPROCS=%d prove %v", procs, time.Since(start).Round(time.Millisecond))
	}
}
