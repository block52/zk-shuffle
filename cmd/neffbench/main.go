// Command neffbench times the Neff shuffle and the share proofs for one
// 52-card deck. It builds for WebAssembly as well as natively, to see what a
// browser would pay:
//
//	go run ./cmd/neffbench
//	GOOS=js GOARCH=wasm go build -o neffbench.wasm ./cmd/neffbench
//	node "$(go env GOROOT)/lib/wasm/wasm_exec_node.js" neffbench.wasm
package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/block52/zk-shuffle/neff"
)

func median(ds []time.Duration) time.Duration {
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[len(ds)/2]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

func main() {
	const n, runs = 52, 7
	ctx := []byte("neffbench")
	secret, key := neff.NewKey(ctx)
	if err := neff.VerifyKey(ctx, key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	in := neff.NewDeck(neff.Curve, n)
	var prove, verify, share, shareVerify []time.Duration
	var size int
	for i := 0; i < runs; i++ {
		t := time.Now()
		out, prf, err := neff.Shuffle(neff.Curve, ctx, key.Public, in)
		prove = append(prove, time.Since(t))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		size = len((&neff.Step{Out: out, Proof: prf}).Bytes())
		t = time.Now()
		err = neff.VerifyShuffle(neff.Curve, ctx, key.Public, in, out, prf)
		verify = append(verify, time.Since(t))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		t = time.Now()
		sh := neff.ProveShare(neff.Curve, ctx, 0, out[0], secret)
		share = append(share, time.Since(t))
		t = time.Now()
		err = neff.VerifyShare(neff.Curve, ctx, 0, out[0], key.Public, sh)
		shareVerify = append(shareVerify, time.Since(t))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Printf("%s/%s, %d cards, median of %d\n", runtime.GOOS, runtime.GOARCH, n, runs)
	fmt.Printf("  shuffle: prove %s, check %s, %d bytes\n", ms(median(prove)), ms(median(verify)), size)
	fmt.Printf("  share:   make %s, check %s, %d bytes\n", ms(median(share)), ms(median(shareVerify)), neff.ShareSize)
}
