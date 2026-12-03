package zkshuffle

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Verifier is all that checking a shuffle needs: the deck size and the
// Groth16 verifying key. The chain, the desktop sidecar and bots use this.
type Verifier struct {
	N  int
	VK groth16.VerifyingKey
}

// Keys is a compiled circuit with its Groth16 keys for one deck size: a
// Verifier plus what proving needs.
type Keys struct {
	Verifier
	CCS constraint.ConstraintSystem
	PK  groth16.ProvingKey
}

// Setup compiles the circuit and runs a local Groth16 setup (spike only).
func Setup(n int) (*Keys, error) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewShuffleCircuit(n))
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, fmt.Errorf("setup: %w", err)
	}
	return &Keys{Verifier: Verifier{N: n, VK: vk}, CCS: ccs, PK: pk}, nil
}

// Step is one shuffle: the new deck and its proof.
type Step struct {
	Out   Deck
	Proof groth16.Proof
}

func ctVars(d Deck, c *ShuffleCircuit, dst []CtVar) {
	for i := range d {
		dst[i] = CtVar{}
		dst[i].C1.X, dst[i].C1.Y = d[i].C1.X, d[i].C1.Y
		dst[i].C2.X, dst[i].C2.Y = d[i].C2.X, d[i].C2.Y
	}
}

func publicAssignment(n int, pk Point, in, out Deck) *ShuffleCircuit {
	w := NewShuffleCircuit(n)
	w.PK.X, w.PK.Y = pk.X, pk.Y
	ctVars(in, w, w.In)
	ctVars(out, w, w.Out)
	return w
}

// Shuffle permutes and re-randomises in under the joint key pk, and proves it.
func (k *Keys) Shuffle(pk Point, in Deck) (*Step, error) {
	if len(in) != k.N {
		return nil, fmt.Errorf("zkshuffle: deck has %d cards, keys are for %d", len(in), k.N)
	}
	if err := checkKey(&pk); err != nil {
		return nil, fmt.Errorf("joint key: %w", err)
	}
	perm, err := randomPerm(k.N) // output j takes input perm[j]; the permutation is private
	if err != nil {
		return nil, err
	}
	out := make(Deck, k.N)
	rs := make([]*big.Int, k.N)
	for j := 0; j < k.N; j++ {
		r, err := RandomScalar()
		if err != nil {
			return nil, err
		}
		rs[j] = r
		out[j] = reencrypt(in[perm[j]], pk, r)
	}

	w := publicAssignment(k.N, pk, in, out)
	for j := 0; j < k.N; j++ {
		for i := 0; i < k.N; i++ {
			w.Perm[j][i] = 0
		}
		w.Perm[j][perm[j]] = 1
		w.R[j] = rs[j]
	}
	full, err := frontend.NewWitness(w, ecc.BN254.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness: %w", err)
	}
	proof, err := groth16.Prove(k.CCS, k.PK, full)
	if err != nil {
		return nil, fmt.Errorf("prove: %w", err)
	}
	return &Step{Out: out, Proof: proof}, nil
}

// randomPerm is a uniform permutation from the system's secure randomness
// (Fisher-Yates; rand.Int is unbiased).
func randomPerm(n int) ([]int, error) {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		p[i], p[j.Int64()] = p[j.Int64()], p[i]
	}
	return p, nil
}

// Verify checks that step.Out is a valid shuffle of in under pk.
//
// It first checks that pk and every point of in are in the prime-order
// subgroup. The output needs no such check: the proof shows each output point
// is an input point plus multiples of the base point and pk.
func (v *Verifier) Verify(pk Point, in Deck, step *Step) error {
	if err := checkKey(&pk); err != nil {
		return fmt.Errorf("joint key: %w", err)
	}
	if err := checkDeck(in); err != nil {
		return fmt.Errorf("input deck: %w", err)
	}
	return v.verify(pk, in, step)
}

// verify is Verify for a pk and input deck already known to be valid.
func (v *Verifier) verify(pk Point, in Deck, step *Step) error {
	if step == nil || step.Proof == nil {
		return fmt.Errorf("zkshuffle: missing proof")
	}
	if len(in) != v.N || len(step.Out) != v.N {
		return fmt.Errorf("zkshuffle: wrong deck size")
	}
	pub, err := frontend.NewWitness(publicAssignment(v.N, pk, in, step.Out), ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("public witness: %w", err)
	}
	return groth16.Verify(step.Proof, v.VK, pub)
}
