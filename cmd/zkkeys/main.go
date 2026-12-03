// Command zkkeys runs a local (single-party, NOT for production) setup and
// writes the key files the benchmarks load: zkkeys <dir> [cards]
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	zkshuffle "github.com/block52/zk-shuffle"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: zkkeys <dir> [cards]")
		os.Exit(2)
	}
	dir, n := os.Args[1], 52
	if len(os.Args) > 2 {
		n, _ = strconv.Atoi(os.Args[2])
	}
	keys, err := zkshuffle.Setup(n)
	must(err)
	must(os.MkdirAll(dir, 0o755))
	ccs, err := os.Create(filepath.Join(dir, "ccs.bin"))
	must(err)
	pk, err := os.Create(filepath.Join(dir, "pk.bin"))
	must(err)
	vk, err := os.Create(filepath.Join(dir, "vk.bin"))
	must(err)
	must(keys.WriteProver(ccs, pk))
	_, err = keys.Verifier.WriteTo(vk)
	must(err)
	for _, f := range []*os.File{ccs, pk, vk} {
		st, _ := f.Stat()
		fmt.Printf("%s %d bytes\n", f.Name(), st.Size())
		must(f.Close())
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
