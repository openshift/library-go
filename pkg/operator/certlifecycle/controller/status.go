package controller

import (
	"context"
	"strings"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

// Outcome is what one sync of one object produced.
type Outcome struct {
	// Degraded is a real failure. Waiting on a gate is never Degraded.
	Degraded error
	// Waiting lists closed gates that deferred the action.
	Waiting []certlifecycle.GateResult
}

// CertificateConditionType returns the operator condition type the
// controller for spec writes: <spec.Name>CertificateDegraded, after the
// controller's name. Operators use it to remove the conditions of
// controllers they no longer run.
func CertificateConditionType(spec certlifecycle.Certificate) string {
	return conditionType(certificateControllerName(spec))
}

// TrustBundleConditionType returns the operator condition type the
// controller for spec writes: <spec.Name>TrustBundleDegraded, after the
// controller's name. Operators use it to remove the conditions of
// controllers they no longer run.
func TrustBundleConditionType(spec certlifecycle.TrustBundle) string {
	return conditionType(trustBundleControllerName(spec))
}

func certificateControllerName(spec certlifecycle.Certificate) string {
	return spec.Name + "Certificate"
}

func trustBundleControllerName(spec certlifecycle.TrustBundle) string {
	return spec.Name + "TrustBundle"
}

// conditionType is the Degraded condition type of the controller named
// controllerName.
func conditionType(controllerName string) string {
	return controllerName + "Degraded"
}

// StatusReporter records an Outcome as the Degraded condition of the
// controller named controllerName: <controllerName>Degraded.
type StatusReporter interface {
	Report(ctx context.Context, controllerName string, o Outcome) error
}

type staticPodReporter struct {
	client v1helpers.StaticPodOperatorClient
}

// NewStaticPodConditionReporter reports conditions on a static pod operator.
func NewStaticPodConditionReporter(c v1helpers.StaticPodOperatorClient) StatusReporter {
	return staticPodReporter{client: c}
}

func (r staticPodReporter) Report(ctx context.Context, controllerName string, o Outcome) error {
	_, _, err := v1helpers.UpdateStaticPodStatus(ctx, r.client, v1helpers.UpdateStaticPodConditionFn(condition(controllerName, o)))
	return err
}

type operatorReporter struct {
	client v1helpers.OperatorClient
}

// NewOperatorConditionReporter reports conditions on a plain operator.
func NewOperatorConditionReporter(c v1helpers.OperatorClient) StatusReporter {
	return operatorReporter{client: c}
}

func (r operatorReporter) Report(ctx context.Context, controllerName string, o Outcome) error {
	_, _, err := v1helpers.UpdateStatus(ctx, r.client, v1helpers.UpdateConditionFn(condition(controllerName, o)))
	return err
}

func condition(controllerName string, o Outcome) operatorv1.OperatorCondition {
	if o.Degraded != nil {
		return operatorv1.OperatorCondition{
			Type:    conditionType(controllerName),
			Status:  operatorv1.ConditionTrue,
			Reason:  "RotationError",
			Message: o.Degraded.Error(),
		}
	}
	waiting := make([]string, 0, len(o.Waiting))
	for _, w := range o.Waiting {
		waiting = append(waiting, w.Gate+": "+w.Reason)
	}
	return operatorv1.OperatorCondition{
		Type:    conditionType(controllerName),
		Status:  operatorv1.ConditionFalse,
		Reason:  "AsExpected",
		Message: strings.Join(waiting, "; "),
	}
}
