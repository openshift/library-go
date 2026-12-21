package crypto

import (
	"fmt"
	"math"
	"testing"
)

func TestKeySpecSecurityLevelRSA(t *testing.T) {
	testCases := []struct {
		name string
		bits int
		want SecurityLevel
	}{
		{
			name: "zero value has no strength",
			bits: 0,
			want: SecurityLevel{},
		},
		{
			name: "RSA-2048",
			bits: 2048,
			want: SecurityLevel{ClassicalBits: 112},
		},
		{
			name: "RSA-3072",
			bits: 3072,
			want: SecurityLevel{ClassicalBits: 128},
		},
		{
			name: "RSA-4096",
			bits: 4096,
			want: SecurityLevel{ClassicalBits: 152},
		},
		{
			name: "RSA-5120",
			bits: 5120,
			want: SecurityLevel{ClassicalBits: 168},
		},
		{
			name: "RSA-6144",
			bits: 6144,
			want: SecurityLevel{ClassicalBits: 176},
		},
		{
			name: "RSA-7168",
			bits: 7168,
			want: SecurityLevel{ClassicalBits: 192},
		},
		{
			name: "RSA-8192",
			bits: 8192,
			want: SecurityLevel{ClassicalBits: 200},
		},
		{
			name: "size between NIST tabulated sizes rounds to the nearest multiple of eight",
			bits: 3000,
			want: SecurityLevel{ClassicalBits: 128},
		},
		{
			name: "above the table is not capped",
			bits: 16384,
			want: SecurityLevel{ClassicalBits: 272},
		},
		{
			// Validate rejects sizes below the floor, so the level is zero
			// even though the NIST estimate for 1024 bits is 80. The zero
			// level compares weaker than every valid spec.
			name: "below the floor has no strength",
			bits: 1024,
			want: SecurityLevel{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := KeySpec{Algorithm: RSAKeyAlgorithm, RSABits: tc.bits}.SecurityLevel()
			if got != tc.want {
				t.Errorf("SecurityLevel() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestRSASecurityBitsMatchesNIST pins the calculated RSA strengths to the
// values NIST publishes in SP 800-56B Rev. 2, Appendix D, Table 4
// ("Estimated Security Strengths of Common RSA Moduli"), which lists both the
// unrounded estimate E and the maximum security strength ES(nBits). The same
// ES values appear in Section 6.3, Table 2.
func TestRSASecurityBitsMatchesNIST(t *testing.T) {
	testCases := []struct {
		nBits int
		// wantE is E as printed by NIST, to one or two decimal places.
		wantE float64
		// wantES is ES(nBits), E rounded to the nearest multiple of 8.
		wantES int
	}{
		{
			nBits:  2048,
			wantE:  110.1,
			wantES: 112,
		},
		{
			nBits:  3072,
			wantE:  131.97,
			wantES: 128,
		},
		{
			nBits:  4096,
			wantE:  149.73,
			wantES: 152,
		},
		{
			nBits:  6144,
			wantE:  178.42,
			wantES: 176,
		},
		{
			nBits:  8192,
			wantE:  201.7,
			wantES: 200,
		},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprintf("RSA-%d", tc.nBits), func(t *testing.T) {
			// NIST prints E to at most two decimals and sometimes one, so
			// allow half of the coarser precision.
			if got := rsaStrengthEstimate(tc.nBits); math.Abs(got-tc.wantE) >= 0.05 {
				t.Errorf("rsaStrengthEstimate(%d) = %.4f, want %.2f (NIST SP 800-56B Rev. 2 Table 4)", tc.nBits, got, tc.wantE)
			}
			if got := rsaSecurityBits(tc.nBits); got != tc.wantES {
				t.Errorf("rsaSecurityBits(%d) = %d, want %d (NIST SP 800-56B Rev. 2 Table 4)", tc.nBits, got, tc.wantES)
			}
		})
	}
}

// TestRSASecurityBitsAppliesNoFloor pins that rsaSecurityBits is plain
// arithmetic: a size below MinRSAKeySize gets its computed estimate rather
// than an error or zero. Rejecting such sizes is KeySpec.Validate's job, so
// KeySpec.SecurityLevel still rates them zero (see
// TestKeySpecSecurityLevelRSA).
func TestRSASecurityBitsAppliesNoFloor(t *testing.T) {
	// E(1024) = 80.00, so ES(1024) = 80, the strength NIST SP 800-57 Part 1
	// Table 2 also gives 1024-bit RSA.
	if got := rsaSecurityBits(1024); got != 80 {
		t.Errorf("rsaSecurityBits(1024) = %d, want 80", got)
	}
}
