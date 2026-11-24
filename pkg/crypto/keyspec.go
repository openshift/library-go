package crypto

import (
	gocrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
)

// MinRSAKeySize is the smallest RSA key size, in bits, that this package
// accepts: KeySpec.Validate rejects smaller sizes, so no KeyPairGenerator
// produces them and KeySpec.SecurityLevel does not rate them.
//
// The floor is this library's baseline, not deployment policy. 2048 bits
// (112-bit security) is the smallest RSA modulus NIST SP 800-131A permits
// for key generation, and no consumer of this library may go below it, so
// it is enforced here for all of them. Everything above the floor is policy
// and belongs in configuration validation (the PKI API and
// pki.KeySpecFromAPI): which sizes and curves are allowed, deprecated
// curves, algorithm bans, minimum security levels. Do not add such checks
// to this package.
//
// Raise the floor only when keys below the new value are unacceptable for
// every consumer. Raising it changes behavior for all of them: specs and
// existing keys below the new value stop validating.
const MinRSAKeySize = 2048

// KeySpec describes the parameters of a key pair. It is plain data: it is
// comparable with ==, printable, and safe to construct as a literal without
// validation. The methods that depend on a valid spec validate it first:
// KeyPairGenerator and Matches return Validate's error, and SecurityLevel
// returns the zero level for an invalid spec.
//
// Exactly one algorithm is set via Algorithm, and only the field for that
// algorithm may be non-zero:
//
//	KeySpec{Algorithm: RSAKeyAlgorithm, RSABits: 3072}
//	KeySpec{Algorithm: ECDSAKeyAlgorithm, ECDSACurve: P384}
//
// The zero value is the absence of a key specification; Validate rejects it.
type KeySpec struct {
	// Algorithm identifies the key algorithm. Required.
	Algorithm KeyAlgorithm
	// RSABits is the RSA key size in bits. Set only when Algorithm is
	// RSAKeyAlgorithm; must be at least MinRSAKeySize.
	RSABits int
	// ECDSACurve is the named ECDSA curve. Set only when Algorithm is
	// ECDSAKeyAlgorithm.
	ECDSACurve ECDSACurve
}

// Validate reports whether s describes a supported key: the algorithm is set
// and known, only the field for that algorithm is set, the RSA size is at or
// above MinRSAKeySize, and the ECDSA curve is supported.
func (s KeySpec) Validate() error {
	switch s.Algorithm {
	case RSAKeyAlgorithm:
		if s.RSABits < MinRSAKeySize {
			return fmt.Errorf("invalid RSA key size %d: must be at least %d bits", s.RSABits, MinRSAKeySize)
		}
		if s.ECDSACurve != "" {
			return fmt.Errorf("RSA key spec must not set an ECDSA curve")
		}
	case ECDSAKeyAlgorithm:
		if _, err := ellipticCurveFor(s.ECDSACurve); err != nil {
			return fmt.Errorf("invalid ECDSA key spec: %w", err)
		}
		if s.RSABits != 0 {
			return fmt.Errorf("ECDSA key spec must not set RSA bits")
		}
	case "":
		return fmt.Errorf("key algorithm is required")
	default:
		return fmt.Errorf("unknown key algorithm: %q", s.Algorithm)
	}
	return nil
}

// KeyPairGenerator validates s and returns a generator producing keys that
// match it. The returned generator self-checks: it returns an error rather
// than a key that does not satisfy s.Matches.
func (s KeySpec) KeyPairGenerator() (KeyPairGenerator, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return keyPairGenerator{spec: s}, nil
}

// SecurityLevel returns the estimated cryptographic strength of the keys s
// describes if Validate accepts s, and the zero SecurityLevel otherwise.
//
// The zero level compares weaker than the level of every valid spec, so
// strength comparisons such as StrongerKeySpec rank invalid specs (the zero
// value, an unknown algorithm or curve, an RSA size below MinRSAKeySize, a
// field set for the wrong algorithm) last instead of ranking them by their
// raw parameters. SecurityLevel is not an estimator for arbitrary keys: an
// invalid spec gets the zero level even when its parameters have a
// published strength.
func (s KeySpec) SecurityLevel() SecurityLevel {
	if s.Validate() != nil {
		return SecurityLevel{}
	}
	switch s.Algorithm {
	case RSAKeyAlgorithm:
		return SecurityLevel{ClassicalBits: rsaSecurityBits(s.RSABits)}
	case ECDSAKeyAlgorithm:
		return SecurityLevel{ClassicalBits: ecdsaCurveBits(s.ECDSACurve)}
	}
	return SecurityLevel{}
}

// String returns a human-readable description of s, for example "RSA 3072"
// or "ECDSA P-384". Specs that Validate rejects still print.
func (s KeySpec) String() string {
	switch s.Algorithm {
	case RSAKeyAlgorithm:
		return fmt.Sprintf("RSA %d", s.RSABits)
	case ECDSAKeyAlgorithm:
		return fmt.Sprintf("ECDSA %s", s.ECDSACurve)
	case "":
		return "no key"
	default:
		return fmt.Sprintf("%s %d %s", s.Algorithm, s.RSABits, s.ECDSACurve)
	}
}

// Matches returns nil if pub is a key whose parameters equal s. It is the
// inverse of KeySpecFromPublicKey.
func (s KeySpec) Matches(pub gocrypto.PublicKey) error {
	if err := s.Validate(); err != nil {
		return fmt.Errorf("key spec is invalid: %w", err)
	}
	actual, err := KeySpecFromPublicKey(pub)
	if err != nil {
		return err
	}
	if actual != s {
		return fmt.Errorf("public key is %s, not %s", actual, s)
	}
	return nil
}

// KeySpecFromPublicKey returns the KeySpec satisfied by pub. It reports an
// error for nil keys and unsupported key types.
func KeySpecFromPublicKey(pub gocrypto.PublicKey) (KeySpec, error) {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if pub == nil {
			return KeySpec{}, fmt.Errorf("RSA public key is nil")
		}
		if pub.N == nil {
			return KeySpec{}, fmt.Errorf("RSA public key has nil modulus")
		}
		return KeySpec{Algorithm: RSAKeyAlgorithm, RSABits: pub.N.BitLen()}, nil
	case *ecdsa.PublicKey:
		if pub == nil {
			return KeySpec{}, fmt.Errorf("ECDSA public key is nil")
		}
		if pub.Curve == nil {
			return KeySpec{}, fmt.Errorf("ECDSA public key has nil curve")
		}
		curve, err := curveFromElliptic(pub.Curve)
		if err != nil {
			return KeySpec{}, err
		}
		return KeySpec{Algorithm: ECDSAKeyAlgorithm, ECDSACurve: curve}, nil
	default:
		return KeySpec{}, fmt.Errorf("unsupported public key type: %T", pub)
	}
}

// StrongerKeySpec returns whichever of a or b provides the higher security
// level. On a tie, ECDSA is preferred over RSA, and otherwise a is returned.
// A spec that Validate rejects compares weaker than every valid spec.
// StrongerKeySpec does not validate its result: if neither a nor b is valid,
// the result is not valid either.
func StrongerKeySpec(a, b KeySpec) KeySpec {
	sa, sb := a.SecurityLevel(), b.SecurityLevel()
	if sb.Compare(sa) > 0 {
		return b
	}
	if sa.Compare(sb) > 0 {
		return a
	}
	// Equal strength: prefer ECDSA over RSA.
	if a.Algorithm == ECDSAKeyAlgorithm {
		return a
	}
	if b.Algorithm == ECDSAKeyAlgorithm {
		return b
	}
	return a
}

func curveFromElliptic(curve elliptic.Curve) (ECDSACurve, error) {
	switch curve {
	case elliptic.P256():
		return P256, nil
	case elliptic.P384():
		return P384, nil
	case elliptic.P521():
		return P521, nil
	default:
		return "", fmt.Errorf("unsupported ECDSA curve: %s", curve.Params().Name)
	}
}
