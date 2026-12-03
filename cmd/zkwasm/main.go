//go:build js && wasm

// Command zkwasm is the prover built for a browser, for measuring only
// (poker-vm#2841). It exposes zkLoad(ccs, pk, vk) and zkProve() to JavaScript;
// both return a JSON string of timings in milliseconds.
package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"syscall/js"
	"time"

	zkshuffle "github.com/block52/zk-shuffle"
)

var keys *zkshuffle.Keys

func goBytes(v js.Value) []byte {
	b := make([]byte, v.Get("byteLength").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func reply(v map[string]any, err error) any {
	if err != nil {
		v = map[string]any{"error": err.Error()}
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func main() {
	js.Global().Set("zkLoad", js.FuncOf(func(_ js.Value, a []js.Value) any {
		start := time.Now()
		ccs, pk, vk := goBytes(a[0]), goBytes(a[1]), goBytes(a[2])
		copied := time.Since(start)
		start = time.Now()
		k, err := zkshuffle.ReadKeys(bytes.NewReader(ccs), bytes.NewReader(pk), bytes.NewReader(vk))
		if err != nil {
			return reply(nil, err)
		}
		keys = k
		runtime.GC()
		return reply(map[string]any{"copyMs": ms(copied), "decodeMs": ms(time.Since(start)), "cards": k.N}, nil)
	}))
	js.Global().Set("zkProve", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		kp, err := zkshuffle.NewKeyPair()
		if err != nil {
			return reply(nil, err)
		}
		deck := zkshuffle.NewDeck(keys.N)
		start := time.Now()
		step, err := keys.Shuffle(kp.Public, deck)
		if err != nil {
			return reply(nil, err)
		}
		proved := time.Since(start)
		start = time.Now()
		if err := keys.Verify(kp.Public, deck, step); err != nil {
			return reply(nil, err)
		}
		return reply(map[string]any{"proveMs": ms(proved), "verifyMs": ms(time.Since(start))}, nil)
	}))
	js.Global().Call("zkReady")
	select {}
}
