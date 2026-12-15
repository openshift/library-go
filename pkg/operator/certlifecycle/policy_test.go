package certlifecycle

import (
	"reflect"
	"testing"
)

func triggerNames(ts []Trigger) []string {
	var out []string
	for _, tr := range ts {
		out = append(out, tr.Name())
	}
	return out
}

func TestPolicies(t *testing.T) {
	t.Run("routine", func(t *testing.T) {
		p := Routine()
		want := []string{"Due", "NearExpiry", "KeyDrift", "SubjectDrift", "IssuerChanged"}
		if got := triggerNames(p.Triggers); !reflect.DeepEqual(got, want) {
			t.Errorf("triggers = %v, want %v", got, want)
		}
		if len(p.Gates) != 1 || p.Gates[0].Name() != "AnyOf(BridgeAvailable,TrustSettled)" {
			t.Errorf("gates = %v", p.Gates)
		}
		if p.Metadata != Reconcile {
			t.Errorf("metadata = %v", p.Metadata)
		}
	})
	t.Run("recovery", func(t *testing.T) {
		p := Recovery()
		if len(p.Triggers) != 0 || len(p.Gates) != 0 || p.Metadata != Preserve {
			t.Errorf("got %+v", p)
		}
	})
	t.Run("GatedBy replaces", func(t *testing.T) {
		g := staticGate("only", true, gateEpoch)
		p := Routine().GatedBy(g)
		if len(p.Gates) != 1 || p.Gates[0].Name() != "only" {
			t.Errorf("gates = %v", p.Gates)
		}
	})
	t.Run("Without drops by name", func(t *testing.T) {
		p := Routine().Without(NearExpiry(0.5))
		want := []string{"Due", "KeyDrift", "SubjectDrift", "IssuerChanged"}
		if got := triggerNames(p.Triggers); !reflect.DeepEqual(got, want) {
			t.Errorf("triggers = %v, want %v", got, want)
		}
	})
	t.Run("With appends without mutating", func(t *testing.T) {
		base := Policy{Triggers: make([]Trigger, 1, 10)}
		base.Triggers[0] = Due()
		a := base.With(KeyDrift())
		b := base.With(SubjectDrift())
		if got := triggerNames(a.Triggers); !reflect.DeepEqual(got, []string{"Due", "KeyDrift"}) {
			t.Errorf("a = %v", got)
		}
		if got := triggerNames(b.Triggers); !reflect.DeepEqual(got, []string{"Due", "SubjectDrift"}) {
			t.Errorf("b = %v", got)
		}
		if len(base.Triggers) != 1 {
			t.Errorf("receiver mutated")
		}
	})
	t.Run("GatedBy and Without do not mutate", func(t *testing.T) {
		base := Routine()
		_ = base.Without(Due())
		_ = base.GatedBy()
		if len(base.Triggers) != 5 || len(base.Gates) != 1 || base.Triggers[0].Name() != "Due" {
			t.Errorf("receiver mutated: %+v", base)
		}
	})
}
