package crypto

import (
	"crypto/fips140"

	configv1 "github.com/openshift/api/config/v1"
)

// fipsTLSGroups is the allowlist of TLSGroup values that may be used in FIPS
// mode. An allowlist is used rather than a blocklist because new groups are
// non-FIPS by default until they complete formal NIST validation (typically
// years), so any future group absent from this set is correctly excluded
// without requiring a library-go update.
//
// The 256-bit classical groups secp256r1 and X25519 are deliberately excluded
// even though secp256r1 is FIPS 186-5 approved: NSA advisory PP-26-4956 asks
// that no 256-bit elliptic curve be accepted for key exchange. secp384r1 and
// secp521r1 are the classical fallback.
//
// SecP384r1MLKEM1024 is allowed because both of its halves are NIST-approved
// (secp384r1 per FIPS 186-5, ML-KEM-1024 per FIPS 203). SecP256r1MLKEM768 is
// excluded because its classical half is a 256-bit curve, and X25519MLKEM768
// is excluded because its classical half (X25519) is not NIST-approved.
//
// KNOWN DIVERGENCE (revisit as part of native Go FIPS adoption, HPSTRAT-723).
// Three sources disagree about the FIPS status of some groups. The openshift/api
// godoc names only X25519MLKEM768 as non-FIPS, so it implicitly allows the rest:
//
//	group               openshift/api godoc   this allowlist   Go native FIPS (fips140=on)
//	X25519              allows                drops            REFUSES
//	secp256r1           allows                drops            NEGOTIATES it
//	X25519MLKEM768      drops                 drops            NEGOTIATES it
//	SecP256r1MLKEM768   allows                drops            NEGOTIATES it
//	SecP384r1MLKEM1024  allows                allows           NEGOTIATES it
//
// Operands linked against an OpenSSL FIPS provider (via cgo) hard-reject groups
// they do not know or do not approve rather than skipping them, which causes
// crash-loops. Such operands need an OpenSSL FIPS provider that approves
// SecP384r1MLKEM1024 (RHEL 10.1 or later); on older bases, set an explicit
// Custom profile without it.
//
// TODO: remove the OpenSSL-driven part of this filtering once Go 1.27 without
// OpenSSL FIPS is supported. When all operands use Go's native FIPS mode,
// crypto/tls filters non-approved groups at negotiation time without crashing.
var fipsTLSGroups = map[configv1.TLSGroup]struct{}{
	configv1.TLSGroupSecP384r1MLKEM1024: {},
	configv1.TLSGroupSecP384r1:          {},
	configv1.TLSGroupSecP521r1:          {},
}

// IsFIPSEnabled reports whether the Go runtime is operating in FIPS 140 mode.
func IsFIPSEnabled() bool {
	return fips140.Enabled()
}

// FIPSApprovedTLSGroups returns the subset of groups that are FIPS-approved,
// preserving order and dropping the rest.
func FIPSApprovedTLSGroups(groups []configv1.TLSGroup) []configv1.TLSGroup {
	approved := make([]configv1.TLSGroup, 0, len(groups))
	for _, g := range groups {
		if _, ok := fipsTLSGroups[g]; !ok {
			continue
		}
		approved = append(approved, g)
	}
	return approved
}
