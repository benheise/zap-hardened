package main

import "math/rand/v2"

// Deterministic source so a failing CIDR probe can be reproduced.
func newRand() *rand.Rand { return rand.New(rand.NewPCG(1, 2)) }
