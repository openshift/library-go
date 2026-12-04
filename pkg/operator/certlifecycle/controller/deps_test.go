package controller

import (
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

func TestDependenciesValidate(t *testing.T) {
	full := func() Dependencies {
		return Dependencies{
			Client:    fake.NewSimpleClientset(),
			Informers: v1helpers.NewKubeInformersForNamespaces(fake.NewSimpleClientset(), "ns"),
			Clock:     clocktesting.NewFakePassiveClock(time.Unix(0, 0)),
			Recorder:  events.NewInMemoryRecorder("test", clocktesting.NewFakePassiveClock(time.Unix(0, 0))),
			Reporter:  NewOperatorConditionReporter(nil),
		}
	}
	testCases := []struct {
		name    string
		mutate  func(*Dependencies)
		wantErr string
	}{
		{
			name:   "valid",
			mutate: func(*Dependencies) {},
		},
		{
			name:    "nil client",
			mutate:  func(d *Dependencies) { d.Client = nil },
			wantErr: "Client",
		},
		{
			name:    "nil informers",
			mutate:  func(d *Dependencies) { d.Informers = nil },
			wantErr: "Informers",
		},
		{
			name:    "nil clock",
			mutate:  func(d *Dependencies) { d.Clock = nil },
			wantErr: "Clock",
		},
		{
			name:    "nil recorder",
			mutate:  func(d *Dependencies) { d.Recorder = nil },
			wantErr: "Recorder",
		},
		{
			name:    "nil reporter",
			mutate:  func(d *Dependencies) { d.Reporter = nil },
			wantErr: "Reporter",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d := full()
			tc.mutate(&d)
			err := d.validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want mention of %s", err, tc.wantErr)
			}
		})
	}
}
