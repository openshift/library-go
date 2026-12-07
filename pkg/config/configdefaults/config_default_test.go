package configdefaults

import (
	"slices"
	"testing"

	configv1 "github.com/openshift/api/config/v1"

	"github.com/openshift/library-go/pkg/crypto"
)

func TestSetRecommendedServingInfoDefaultsCurvePreferences(t *testing.T) {
	want, unrecognized := crypto.TLSGroupsToCurvePreferences(crypto.DefaultTLSGroups())
	if len(unrecognized) > 0 {
		t.Fatalf("default TLS groups %q have no curve mapping", unrecognized)
	}

	t.Run("empty gets the default", func(t *testing.T) {
		config := &configv1.ServingInfo{}
		SetRecommendedServingInfoDefaults(config)
		if !slices.Equal(config.CurvePreferences, want) {
			t.Errorf("CurvePreferences = %v, want %v", config.CurvePreferences, want)
		}
	})

	t.Run("explicit is kept", func(t *testing.T) {
		explicit := []int32{25} // secp521r1
		config := &configv1.ServingInfo{CurvePreferences: explicit}
		SetRecommendedServingInfoDefaults(config)
		if !slices.Equal(config.CurvePreferences, explicit) {
			t.Errorf("CurvePreferences = %v, want %v", config.CurvePreferences, explicit)
		}
	})
}
