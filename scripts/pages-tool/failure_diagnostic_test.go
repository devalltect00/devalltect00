// Diagnostic fixtures prove unknown errors and synthetic credential canaries remain absent from console output.
package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestDeploymentFailureDiagnostic exposes exactly the closed phases, never arbitrary caller/provider error text.
func TestDeploymentFailureDiagnostic(t *testing.T) {
	for _, phase := range []string{"ARTIFACT_ACQUISITION", "RUNTIME_CLIENTS", "OIDC_ISSUANCE", "RECEIVER_AUTHORIZATION", "WRITE_ADMISSION", "PAGES_CREATE", "REPORT_IDENTITY", "OPERATION_REPORT"} {
		want := errReceiver.Error() + ": " + phase
		if got := deploymentFailureDiagnostic(fmt.Errorf("%w: %s", errReceiver, phase)); got != want {
			t.Fatal("safe phase hidden")
		}
	}
	for _, err := range []error{nil, errReceiver, errors.New("fixture-private-capability"), fmt.Errorf("%w: RECEIVER_AUTHORIZATION fixture-private-capability", errReceiver), fmt.Errorf("%w: UNKNOWN", errReceiver), errors.New(errReceiver.Error() + ": PAGES_CREATE")} {
		got := deploymentFailureDiagnostic(err)
		if got != errReceiver.Error() || strings.Contains(got, "fixture-private-capability") {
			t.Fatal("unreviewed diagnostic exposed")
		}
	}
}
