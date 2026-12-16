//go:build go1.27

package crypto

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
)

// crypto/mldsa is new in Go 1.27. Keeping it behind a build tag lets
// library-go, and every operator that vendors it, keep building with older
// toolchains, which cannot generate or recognize ML-DSA keys. Each function
// here has a counterpart in mldsa_pre_go127.go.

const mldsaSupported = true

func mldsaParameters(ps MLDSAParameterSet) (mldsa.Parameters, error) {
	switch ps {
	case MLDSA44:
		return mldsa.MLDSA44(), nil
	case MLDSA65:
		return mldsa.MLDSA65(), nil
	case MLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unsupported ML-DSA parameter set: %q", ps)
	}
}

func generateMLDSAKey(ps MLDSAParameterSet) (crypto.PublicKey, crypto.PrivateKey, error) {
	params, err := mldsaParameters(ps)
	if err != nil {
		return nil, nil, err
	}
	privateKey, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, err
	}
	return privateKey.Public(), privateKey, nil
}

// mldsaParameterSetOf reports the parameter set of pub, and false if pub is
// not an ML-DSA public key.
func mldsaParameterSetOf(pub crypto.PublicKey) (MLDSAParameterSet, bool) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok || k == nil {
		return "", false
	}
	switch k.Parameters() {
	case mldsa.MLDSA44():
		return MLDSA44, true
	case mldsa.MLDSA65():
		return MLDSA65, true
	case mldsa.MLDSA87():
		return MLDSA87, true
	}
	return "", true
}

// mldsaPublicKeyBytes returns the FIPS 204 encoding of pub, which is also the
// subjectPublicKey BIT STRING contents in a certificate, and false if pub is
// not an ML-DSA public key.
func mldsaPublicKeyBytes(pub crypto.PublicKey) ([]byte, bool) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok || k == nil {
		return nil, false
	}
	return k.Bytes(), true
}
