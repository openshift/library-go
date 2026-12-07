package crypto

import (
	"crypto/tls"
	"slices"
	"testing"

	configv1 "github.com/openshift/api/config/v1"
)

// TestFIPSApprovedTLSGroups pins the FIPS allowlist: secp384r1, secp521r1 and
// the SecP384r1MLKEM1024 hybrid are approved. The 256-bit classical groups and
// the hybrids built on them are not. See tls_fips.go for why.
func TestFIPSApprovedTLSGroups(t *testing.T) {
	perGroup := []struct {
		name         string
		group        configv1.TLSGroup
		wantApproved bool
	}{
		{"secp256r1 is not approved", configv1.TLSGroupSecP256r1, false},
		{"secp384r1 is approved", configv1.TLSGroupSecP384r1, true},
		{"secp521r1 is approved", configv1.TLSGroupSecP521r1, true},
		{"X25519 is not approved", configv1.TLSGroupX25519, false},
		{"X25519MLKEM768 hybrid is not approved", configv1.TLSGroupX25519MLKEM768, false},
		{"SecP256r1MLKEM768 hybrid is not approved", configv1.TLSGroupSecP256r1MLKEM768, false},
		{"SecP384r1MLKEM1024 hybrid is approved", configv1.TLSGroupSecP384r1MLKEM1024, true},
		{"unknown group is not approved", configv1.TLSGroup("UnknownFutureGroup"), false},
	}
	for _, tc := range perGroup {
		t.Run(tc.name, func(t *testing.T) {
			got := FIPSApprovedTLSGroups([]configv1.TLSGroup{tc.group})
			gotApproved := len(got) == 1
			if gotApproved != tc.wantApproved {
				t.Errorf("fipsApprovedTLSGroups(%q) = %v, want approved=%v", tc.group, got, tc.wantApproved)
			}
		})
	}

	t.Run("filters a mixed list preserving order", func(t *testing.T) {
		in := []configv1.TLSGroup{
			configv1.TLSGroupX25519MLKEM768,
			configv1.TLSGroupSecP521r1,
			configv1.TLSGroupX25519,
			configv1.TLSGroupSecP384r1MLKEM1024,
			configv1.TLSGroupSecP256r1,
			configv1.TLSGroupSecP384r1,
		}
		want := []configv1.TLSGroup{configv1.TLSGroupSecP521r1, configv1.TLSGroupSecP384r1MLKEM1024, configv1.TLSGroupSecP384r1}
		if got := FIPSApprovedTLSGroups(in); !slices.Equal(got, want) {
			t.Errorf("fipsApprovedTLSGroups(%q) = %q, want %q", in, got, want)
		}
	})

	t.Run("empty input yields empty output", func(t *testing.T) {
		if got := FIPSApprovedTLSGroups(nil); len(got) != 0 {
			t.Errorf("fipsApprovedTLSGroups(nil) = %q, want empty", got)
		}
	})
}

// TestDefaultTLSGroups pins the default group list: no 256-bit classical group
// (X25519, secp256r1) in either mode.
func TestDefaultTLSGroups(t *testing.T) {
	tests := []struct {
		name string
		fips bool
		want []configv1.TLSGroup
	}{
		{
			name: "non-FIPS",
			want: []configv1.TLSGroup{
				configv1.TLSGroupX25519MLKEM768,
				configv1.TLSGroupSecP256r1MLKEM768,
				configv1.TLSGroupSecP384r1MLKEM1024,
				configv1.TLSGroupSecP384r1,
				configv1.TLSGroupSecP521r1,
			},
		},
		{
			name: "FIPS",
			fips: true,
			want: []configv1.TLSGroup{
				configv1.TLSGroupSecP384r1MLKEM1024,
				configv1.TLSGroupSecP384r1,
				configv1.TLSGroupSecP521r1,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := defaultTLSGroupsForFIPS(tc.fips)
			if !slices.Equal(got, tc.want) {
				t.Errorf("defaultTLSGroupsForFIPS(%v) = %q, want %q", tc.fips, got, tc.want)
			}
			for _, weak := range []configv1.TLSGroup{configv1.TLSGroupX25519, configv1.TLSGroupSecP256r1} {
				if slices.Contains(got, weak) {
					t.Errorf("defaultTLSGroupsForFIPS(%v) contains 256-bit classical group %q", tc.fips, weak)
				}
			}
			if _, unrecognized := TLSGroupsToCurveIDs(got); len(unrecognized) > 0 {
				t.Errorf("default groups %q have no tls.CurveID mapping", unrecognized)
			}
		})
	}

	t.Run("callers cannot mutate the package default", func(t *testing.T) {
		got := defaultTLSGroupsForFIPS(false)
		got[0] = configv1.TLSGroupX25519
		if defaultTLSGroups[0] == configv1.TLSGroupX25519 {
			t.Fatal("defaultTLSGroupsForFIPS returned the package-level slice")
		}
	})
}

func TestDefaultCurvePreferencesMatchRuntime(t *testing.T) {
	want, _ := TLSGroupsToCurveIDs(DefaultTLSGroups())
	if got := DefaultCurvePreferences(); !slices.Equal(got, want) {
		t.Errorf("DefaultCurvePreferences() = %v, want %v", got, want)
	}
}

func TestSecureTLSConfigCurvePreferences(t *testing.T) {
	t.Run("empty gets the default", func(t *testing.T) {
		got := SecureTLSConfig(&tls.Config{}).CurvePreferences
		if !slices.Equal(got, DefaultCurvePreferences()) {
			t.Errorf("CurvePreferences = %v, want %v", got, DefaultCurvePreferences())
		}
	})
	t.Run("explicit is kept", func(t *testing.T) {
		explicit := []tls.CurveID{tls.CurveP521}
		got := SecureTLSConfig(&tls.Config{CurvePreferences: explicit}).CurvePreferences
		if !slices.Equal(got, explicit) {
			t.Errorf("CurvePreferences = %v, want %v", got, explicit)
		}
	})
}
