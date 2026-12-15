// Package controller wires certlifecycle's pure planning functions into
// per-object controllers.
package controller

import (
	"errors"
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/clock"

	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

// Dependencies are the shared collaborators every certlifecycle controller
// needs. All fields are required.
type Dependencies struct {
	Client    kubernetes.Interface
	Informers v1helpers.KubeInformersForNamespaces
	// Clock is required so time is injectable and never read implicitly.
	Clock    clock.PassiveClock
	Recorder events.Recorder
	// Reporter writes one Degraded condition per controller, named after the
	// controller (CertificateConditionType, TrustBundleConditionType).
	Reporter StatusReporter
}

func (d Dependencies) validate() error {
	var errs []error
	if d.Client == nil {
		errs = append(errs, fmt.Errorf("Client is required"))
	}
	if d.Informers == nil {
		errs = append(errs, fmt.Errorf("Informers is required"))
	}
	if d.Clock == nil {
		errs = append(errs, fmt.Errorf("Clock is required"))
	}
	if d.Recorder == nil {
		errs = append(errs, fmt.Errorf("Recorder is required"))
	}
	if d.Reporter == nil {
		errs = append(errs, fmt.Errorf("Reporter is required"))
	}
	return errors.Join(errs...)
}
