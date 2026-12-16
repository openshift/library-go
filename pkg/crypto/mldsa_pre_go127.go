//go:build !go1.27

package crypto

import "crypto"

// Counterparts of mldsa_go127.go for toolchains without crypto/mldsa. No key
// built by such a toolchain can be ML-DSA, so the predicates always say no.

const mldsaSupported = false

func generateMLDSAKey(MLDSAParameterSet) (crypto.PublicKey, crypto.PrivateKey, error) {
	return nil, nil, errMLDSAUnsupported
}

func mldsaParameterSetOf(crypto.PublicKey) (MLDSAParameterSet, bool) {
	return "", false
}

func mldsaPublicKeyBytes(crypto.PublicKey) ([]byte, bool) {
	return nil, false
}
