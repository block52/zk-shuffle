package zkshuffle

import (
	"github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
)

// CtVar is a ciphertext inside the circuit.
type CtVar struct{ C1, C2 tedwards.Point }

// ShuffleCircuit proves: Out is a permutation of In with every ciphertext
// re-randomised under PK. Public: PK, In, Out. Private: the permutation as a
// 0/1 matrix and the re-randomisation scalars.
type ShuffleCircuit struct {
	PK  tedwards.Point `gnark:",public"`
	In  []CtVar        `gnark:",public"`
	Out []CtVar        `gnark:",public"`

	// Perm[j][i] = 1 when output position j takes input position i.
	Perm [][]frontend.Variable
	R    []frontend.Variable
}

// NewShuffleCircuit allocates a circuit for n cards (used to compile and as a witness shell).
func NewShuffleCircuit(n int) *ShuffleCircuit {
	c := &ShuffleCircuit{
		In:   make([]CtVar, n),
		Out:  make([]CtVar, n),
		Perm: make([][]frontend.Variable, n),
		R:    make([]frontend.Variable, n),
	}
	for j := range c.Perm {
		c.Perm[j] = make([]frontend.Variable, n)
	}
	return c
}

func (c *ShuffleCircuit) Define(api frontend.API) error {
	n := len(c.In)
	curve, err := tedwards.NewEdCurve(api, twistededwards.BN254)
	if err != nil {
		return err
	}
	base := tedwards.Point{X: curve.Params().Base[0], Y: curve.Params().Base[1]}

	// Perm is a permutation matrix: bits, every row and column sums to one.
	for j := 0; j < n; j++ {
		row, col := frontend.Variable(0), frontend.Variable(0)
		for i := 0; i < n; i++ {
			api.AssertIsBoolean(c.Perm[j][i])
			row = api.Add(row, c.Perm[j][i])
			col = api.Add(col, c.Perm[i][j])
		}
		api.AssertIsEqual(row, 1)
		api.AssertIsEqual(col, 1)
	}

	for j := 0; j < n; j++ {
		sel := func(get func(CtVar) tedwards.Point) tedwards.Point {
			x, y := frontend.Variable(0), frontend.Variable(0)
			for i := 0; i < n; i++ {
				p := get(c.In[i])
				x = api.Add(x, api.Mul(c.Perm[j][i], p.X))
				y = api.Add(y, api.Mul(c.Perm[j][i], p.Y))
			}
			return tedwards.Point{X: x, Y: y}
		}
		c1 := sel(func(v CtVar) tedwards.Point { return v.C1 })
		c2 := sel(func(v CtVar) tedwards.Point { return v.C2 })

		rB := curve.ScalarMul(base, c.R[j])
		rPK := curve.ScalarMul(c.PK, c.R[j])
		o1 := curve.Add(c1, rB)
		o2 := curve.Add(c2, rPK)
		api.AssertIsEqual(o1.X, c.Out[j].C1.X)
		api.AssertIsEqual(o1.Y, c.Out[j].C1.Y)
		api.AssertIsEqual(o2.X, c.Out[j].C2.X)
		api.AssertIsEqual(o2.Y, c.Out[j].C2.Y)
	}
	return nil
}
