package certlifecycle

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
)

var gateEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func TestTrustSettled(t *testing.T) {
	root := testpki.NewRoot(t, "root", gateEpoch, 10*time.Hour)
	anchor := root.Config.Certs[0]
	gate := TrustSettled(After(36 * time.Minute))

	testCases := []struct {
		name          string
		ctx           GateContext
		wantOpen      bool
		wantRecheckAt time.Time
		wantReason    string
	}{
		{
			name: "anchor not in bundle",
			ctx: GateContext{
				Anchor: anchor,
				Now:    gateEpoch.Add(10 * time.Minute),
			},
		},
		{
			name: "in bundle but too young",
			ctx: GateContext{
				Anchor:     anchor,
				TrustedVia: root.Config.Certs,
				Now:        gateEpoch.Add(10 * time.Minute),
			},
			wantRecheckAt: gateEpoch.Add(36 * time.Minute),
			wantReason: fmt.Sprintf("anchor %q trusted since %s, settles at %s", "root",
				gateEpoch.UTC().Format(time.RFC3339), gateEpoch.Add(36*time.Minute).UTC().Format(time.RFC3339)),
		},
		{
			name: "in bundle and old enough",
			ctx: GateContext{
				Anchor:     anchor,
				TrustedVia: root.Config.Certs,
				Now:        gateEpoch.Add(37 * time.Minute),
			},
			wantOpen: true,
		},
		{
			name:       "nil anchor",
			ctx:        GateContext{Now: gateEpoch},
			wantReason: "no trust anchor",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := gate.Evaluate(struct{}{}, tc.ctx)
			if got.Open != tc.wantOpen {
				t.Errorf("Open = %v, want %v (%s)", got.Open, tc.wantOpen, got.Reason)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
			if got.Gate != "TrustSettled" {
				t.Errorf("Gate = %q", got.Gate)
			}
			if !strings.Contains(got.Reason, tc.wantReason) {
				t.Errorf("Reason = %q, want it to contain %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestTrustSettledClosedReasonIsTimeInvariant(t *testing.T) {
	root := testpki.NewRoot(t, "root", gateEpoch, 10*time.Hour)
	gate := TrustSettled(After(36 * time.Minute))
	evaluate := func(now time.Time) GateResult {
		return gate.Evaluate(struct{}{}, GateContext{
			Anchor:     root.Config.Certs[0],
			TrustedVia: root.Config.Certs,
			Now:        now,
		})
	}

	first := evaluate(gateEpoch.Add(10 * time.Minute))
	later := evaluate(gateEpoch.Add(25 * time.Minute))
	if first.Open || later.Open {
		t.Fatalf("gate open inside the settle window: %+v, %+v", first, later)
	}
	if first.Reason != later.Reason {
		t.Errorf("Reason changed while waiting: %q then %q", first.Reason, later.Reason)
	}
}

func TestFractionOfRenewAfter(t *testing.T) {
	c := Certificate{Lifetime: Lifetime{Validity: 100 * time.Hour, RenewAfter: 60 * time.Hour}}
	if got := FractionOfRenewAfter(0.1)(c); got != 6*time.Hour {
		t.Errorf("got %v, want 6h", got)
	}
}

func TestBridgeAvailable(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", gateEpoch, 10*time.Hour)
	s2 := testpki.NewRoot(t, "s2", gateEpoch, 20*time.Hour)
	bridge := testpki.Bridge(t, s2, s1, gateEpoch)
	issuerChain := append(append([]*x509.Certificate{}, s2.Config.Certs...), bridge)
	gate := BridgeAvailable()

	testCases := []struct {
		name     string
		ctx      GateContext
		wantOpen bool
	}{
		{
			name: "bridge to trusted previous",
			ctx: GateContext{
				IssuerChain: issuerChain,
				TrustedVia:  s1.Config.Certs,
				Now:         gateEpoch.Add(time.Hour),
			},
			wantOpen: true,
		},
		{
			name: "bridge expired",
			ctx: GateContext{
				IssuerChain: issuerChain,
				TrustedVia:  s1.Config.Certs,
				Now:         gateEpoch.Add(11 * time.Hour),
			},
		},
		{
			name: "previous not in bundle",
			ctx: GateContext{
				IssuerChain: issuerChain,
				TrustedVia:  s2.Config.Certs,
				Now:         gateEpoch.Add(time.Hour),
			},
		},
		{
			name: "no bridge",
			ctx: GateContext{
				IssuerChain: s2.Config.Certs,
				TrustedVia:  s1.Config.Certs,
				Now:         gateEpoch.Add(time.Hour),
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := gate.Evaluate(struct{}{}, tc.ctx)
			if got.Open != tc.wantOpen {
				t.Errorf("Open = %v, want %v (%s)", got.Open, tc.wantOpen, got.Reason)
			}
			if got.Gate != "BridgeAvailable" {
				t.Errorf("Gate = %q", got.Gate)
			}
		})
	}
}

func TestBridgeAvailableLeafUnderIntermediate(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", gateEpoch, 10*time.Hour)
	s2 := testpki.NewRoot(t, "s2", gateEpoch, 20*time.Hour)
	inter := testpki.NewIntermediate(t, s2, "inter", gateEpoch, 5*time.Hour)
	bridge := testpki.Bridge(t, s2, s1, gateEpoch)
	chain := append(append([]*x509.Certificate{}, inter.Config.Certs...), bridge)
	got := BridgeAvailable().Evaluate(struct{}{}, GateContext{IssuerChain: chain, TrustedVia: s1.Config.Certs, Now: gateEpoch.Add(time.Hour)})
	if !got.Open {
		t.Errorf("want open: %s", got.Reason)
	}
}

func erroringGate(name string) Gate {
	return NewGate(name, nil,
		func(context.Context) (struct{}, error) { return struct{}{}, errors.New("boom") },
		func(struct{}, GateContext) GateResult { return GateResult{Open: true} },
	)
}

func staticGate(name string, open bool, recheck time.Time) Gate {
	return NewContextGate(name, func(GateContext) GateResult {
		return GateResult{Open: open, Reason: name + " reason", RecheckAt: recheck}
	})
}

func evalObserved(t *testing.T, g Gate) GateResult {
	t.Helper()
	og := ObserveGates(context.Background(), []Gate{g})
	if len(og) != 1 {
		t.Fatalf("ObserveGates returned %d", len(og))
	}
	return og[0].Evaluate(GateContext{})
}

func TestAnyOfFailsClosedPerChild(t *testing.T) {
	t.Run("erroring child does not block open sibling", func(t *testing.T) {
		got := evalObserved(t, AnyOf(erroringGate("bad"), staticGate("good", true, time.Time{})))
		if !got.Open {
			t.Errorf("want open: %s", got.Reason)
		}
	})
	t.Run("erroring child with closed sibling", func(t *testing.T) {
		got := evalObserved(t, AnyOf(erroringGate("bad"), staticGate("shut", false, time.Time{})))
		if got.Open {
			t.Fatalf("want closed")
		}
		if !strings.Contains(got.Reason, "cannot read inputs") {
			t.Errorf("reason = %q", got.Reason)
		}
		if got.Gate != "AnyOf(bad,shut)" {
			t.Errorf("Gate = %q", got.Gate)
		}
	})
}

func TestAllOf(t *testing.T) {
	early := gateEpoch.Add(time.Minute)
	late := gateEpoch.Add(time.Hour)
	testCases := []struct {
		name          string
		gates         []Gate
		wantOpen      bool
		wantRecheckAt time.Time
		wantName      string
	}{
		{
			name:     "all open",
			gates:    []Gate{staticGate("a", true, time.Time{}), staticGate("b", true, time.Time{})},
			wantOpen: true,
			wantName: "AllOf(a,b)",
		},
		{
			name:          "earliest recheck wins, zero ignored",
			gates:         []Gate{staticGate("a", false, late), staticGate("b", false, early), staticGate("c", false, time.Time{})},
			wantRecheckAt: early,
			wantName:      "AllOf(a,b,c)",
		},
		{
			name:     "erroring child closes",
			gates:    []Gate{staticGate("a", true, time.Time{}), erroringGate("bad")},
			wantName: "AllOf(a,bad)",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalObserved(t, AllOf(tc.gates...))
			if got.Open != tc.wantOpen {
				t.Errorf("Open = %v (%s)", got.Open, got.Reason)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
			if got.Gate != tc.wantName {
				t.Errorf("Gate = %q, want %q", got.Gate, tc.wantName)
			}
		})
	}
}

func TestNewGateFactsMismatch(t *testing.T) {
	g := NewGate("typed", nil,
		func(context.Context) (int, error) { return 1, nil },
		func(int, GateContext) GateResult { return GateResult{Open: true} },
	)
	got := g.Evaluate("not an int", GateContext{})
	if got.Open || !strings.Contains(got.Reason, "internal error") {
		t.Errorf("got %+v", got)
	}
	if got.Gate != "typed" {
		t.Errorf("Gate = %q", got.Gate)
	}
}

func TestNewGateOverwritesGateName(t *testing.T) {
	g := NewContextGate("mine", func(GateContext) GateResult { return GateResult{Gate: "other", Open: true} })
	if got := g.Evaluate(struct{}{}, GateContext{}); got.Gate != "mine" {
		t.Errorf("Gate = %q", got.Gate)
	}
}

func TestGateInputsUnion(t *testing.T) {
	var inf factory.Informer
	g := NewGate("withInputs", []factory.Informer{inf}, func(context.Context) (int, error) { return 0, nil }, func(int, GateContext) GateResult { return GateResult{} })
	if got := AnyOf(g, g).Inputs(); len(got) != 2 {
		t.Errorf("Inputs len = %d, want 2", len(got))
	}
	if got := staticGate("x", true, time.Time{}).Inputs(); len(got) != 0 {
		t.Errorf("context gate inputs = %v", got)
	}
}

func TestEarliest(t *testing.T) {
	a := gateEpoch
	b := gateEpoch.Add(time.Hour)
	testCases := []struct {
		name string
		x    time.Time
		y    time.Time
		want time.Time
	}{
		{
			name: "both zero",
		},
		{
			name: "first zero",
			y:    b,
			want: b,
		},
		{
			name: "second zero",
			x:    a,
			want: a,
		},
		{
			name: "first earlier",
			x:    a,
			y:    b,
			want: a,
		},
		{
			name: "second earlier",
			x:    b,
			y:    a,
			want: a,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := earliest(tc.x, tc.y); !got.Equal(tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestObservedGateError(t *testing.T) {
	og := ObservedGate{Gate: staticGate("g", true, time.Time{}), Err: errors.New("nope")}
	got := og.Evaluate(GateContext{})
	if got.Open || got.Reason != "cannot read inputs: nope" || got.Gate != "g" {
		t.Errorf("got %+v", got)
	}
}
