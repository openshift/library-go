//go:build !go1.27

package crypto

import (
	"errors"
	"testing"
)

// Without crypto/mldsa the generator must refuse up front, so that a PKI
// resource asking for ML-DSA fails loudly instead of producing another key type.
func TestNewMLDSAKeyPairGeneratorUnsupported(t *testing.T) {
	for _, ps := range []MLDSAParameterSet{MLDSA44, MLDSA65, MLDSA87} {
		_, err := NewMLDSAKeyPairGenerator(ps)
		if !errors.Is(err, errMLDSAUnsupported) {
			t.Errorf("NewMLDSAKeyPairGenerator(%s) error = %v, want %v", ps, err, errMLDSAUnsupported)
		}
	}
}

func TestNewMLDSAKeyPairGeneratorRejectsUnknownParameterSetPreGo127(t *testing.T) {
	_, err := NewMLDSAKeyPairGenerator("MLDSA99")
	if err == nil || errors.Is(err, errMLDSAUnsupported) {
		t.Errorf("NewMLDSAKeyPairGenerator(MLDSA99) error = %v, want an invalid parameter set error", err)
	}
}
