package zkshuffle

import (
	"fmt"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

// WriteProver writes what a prover needs besides the verifier: the compiled
// circuit and the proving key (uncompressed, so it loads fast).
func (k *Keys) WriteProver(ccs, pk io.Writer) error {
	if _, err := k.CCS.WriteTo(ccs); err != nil {
		return fmt.Errorf("circuit: %w", err)
	}
	if _, err := k.PK.WriteRawTo(pk); err != nil {
		return fmt.Errorf("proving key: %w", err)
	}
	return nil
}

// ReadKeys loads a prover's keys. All three inputs are trusted (they ship
// with the software): the proving key is read without point checks.
func ReadKeys(ccs, pk, vk io.Reader) (*Keys, error) {
	v, err := ReadVerifier(vk)
	if err != nil {
		return nil, err
	}
	cs := groth16.NewCS(ecc.BN254)
	if _, err := cs.ReadFrom(ccs); err != nil {
		return nil, fmt.Errorf("circuit: %w", err)
	}
	p := groth16.NewProvingKey(ecc.BN254)
	if _, err := p.UnsafeReadFrom(pk); err != nil {
		return nil, fmt.Errorf("proving key: %w", err)
	}
	return &Keys{Verifier: *v, CCS: cs, PK: p}, nil
}
