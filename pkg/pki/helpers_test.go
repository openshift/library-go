package pki

import (
	"github.com/openshift/library-go/pkg/crypto"
)

// rsaKeySpec returns an RSA key spec for tests. Tests use specs as key
// expectations, checked with KeySpec.Matches or compared with ==.
func rsaKeySpec(bits int) crypto.KeySpec {
	return crypto.KeySpec{Algorithm: crypto.RSAKeyAlgorithm, RSABits: bits}
}

// ecdsaKeySpec returns an ECDSA key spec for tests.
func ecdsaKeySpec(curve crypto.ECDSACurve) crypto.KeySpec {
	return crypto.KeySpec{Algorithm: crypto.ECDSAKeyAlgorithm, ECDSACurve: curve}
}

// mustGenerator returns the generator for spec, panicking if spec is invalid.
// It is for tests whose specs are known valid.
func mustGenerator(spec crypto.KeySpec) crypto.KeyPairGenerator {
	g, err := spec.KeyPairGenerator()
	if err != nil {
		panic(err)
	}
	return g
}
