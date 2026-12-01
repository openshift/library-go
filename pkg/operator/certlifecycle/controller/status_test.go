package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

func TestReporters(t *testing.T) {
	testCases := []struct {
		name        string
		outcome     Outcome
		wantStatus  operatorv1.ConditionStatus
		wantReason  string
		wantMessage string
	}{
		{
			name:        "error",
			outcome:     Outcome{Degraded: errors.New("boom")},
			wantStatus:  operatorv1.ConditionTrue,
			wantReason:  "RotationError",
			wantMessage: "boom",
		},
		{
			name: "waiting",
			outcome: Outcome{Waiting: []certlifecycle.GateResult{
				{Gate: "TrustSettled", Reason: "bundle not settled", RecheckAt: time.Unix(1, 0)},
				{Gate: "BridgeAvailable", Reason: "no bridge"},
			}},
			wantStatus:  operatorv1.ConditionFalse,
			wantReason:  "AsExpected",
			wantMessage: "TrustSettled: bundle not settled; BridgeAvailable: no bridge",
		},
		{
			name:       "healthy",
			outcome:    Outcome{},
			wantStatus: operatorv1.ConditionFalse,
			wantReason: "AsExpected",
		},
	}
	for _, tc := range testCases {
		t.Run("staticpod/"+tc.name, func(t *testing.T) {
			client := v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{}, &operatorv1.StaticPodOperatorStatus{}, nil, nil)
			if err := NewStaticPodConditionReporter(client).Report(context.Background(), "KubeletClient", tc.outcome); err != nil {
				t.Fatal(err)
			}
			_, status, _, _ := client.GetStaticPodOperatorState()
			checkCondition(t, status.Conditions, tc.wantStatus, tc.wantReason, tc.wantMessage)
		})
		t.Run("operator/"+tc.name, func(t *testing.T) {
			client := v1helpers.NewFakeOperatorClient(&operatorv1.OperatorSpec{}, &operatorv1.OperatorStatus{}, nil)
			if err := NewOperatorConditionReporter(client).Report(context.Background(), "KubeletClient", tc.outcome); err != nil {
				t.Fatal(err)
			}
			_, status, _, _ := client.GetOperatorState()
			checkCondition(t, status.Conditions, tc.wantStatus, tc.wantReason, tc.wantMessage)
		})
	}
}

func checkCondition(t *testing.T, conds []operatorv1.OperatorCondition, status operatorv1.ConditionStatus, reason, message string) {
	t.Helper()
	if len(conds) != 1 {
		t.Fatalf("want 1 condition, got %v", conds)
	}
	c := conds[0]
	if c.Type != "KubeletClientDegraded" {
		t.Errorf("type = %q", c.Type)
	}
	if c.Status != status || c.Reason != reason || c.Message != message {
		t.Errorf("got %s/%s/%q, want %s/%s/%q", c.Status, c.Reason, c.Message, status, reason, message)
	}
}
