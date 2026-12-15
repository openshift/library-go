package controller

import (
	"reflect"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// sameObject reports whether the clientset and lister agree: both missing,
// or both present with equal content.
func sameObject[T any](want *T, err error, got *T, listerErr error) bool {
	if apierrors.IsNotFound(err) || apierrors.IsNotFound(listerErr) {
		return apierrors.IsNotFound(err) && apierrors.IsNotFound(listerErr)
	}
	if err != nil || listerErr != nil {
		return false
	}
	return reflect.DeepEqual(want, got)
}
