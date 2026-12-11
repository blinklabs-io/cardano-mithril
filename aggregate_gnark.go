//go:build !cgo || !mithril_blst

// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"slices"
)

func aggregate(entries []entry, weights [][16]byte) (signaturePoint, keyPoint, error) {
	if len(entries) == 1 {
		return entries[0].sigma, entries[0].key, nil
	}
	scalars := make([]fr.Element, len(entries))
	keys := make([]curve.G2Affine, len(entries))
	sigs := make([]curve.G1Affine, len(entries))
	for i, e := range entries {
		// blst's 128-bit scalars are little endian. SetBytes takes big endian.
		scalar := weights[i]
		slices.Reverse(scalar[:])
		scalars[i].SetBytes(scalar[:])
		keys[i] = e.key.G2Affine
		sigs[i] = e.sigma.G1Affine
	}
	var sig signaturePoint
	var key keyPoint
	conf := ecc.MultiExpConfig{NbTasks: 1}
	if _, err := sig.MultiExp(sigs, scalars, conf); err != nil {
		return sig, key, err
	}
	_, err := key.MultiExp(keys, scalars, conf)
	return sig, key, err
}

func checkPairing(sig signaturePoint, key keyPoint, msg []byte) bool {
	if sig.IsInfinity() || key.IsInfinity() {
		return false
	}
	h, err := curve.HashToG1(msg, nil)
	if err != nil {
		return false
	}
	_, _, _, g := curve.Generators()
	var neg curve.G1Affine
	neg.Neg(&sig.G1Affine)
	ok, err := curve.PairingCheck([]curve.G1Affine{neg, h}, []curve.G2Affine{g, key.G2Affine})
	return err == nil && ok
}
