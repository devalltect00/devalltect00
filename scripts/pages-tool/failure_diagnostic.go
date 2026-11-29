// Failure diagnostics expose only fixed, reviewed phase codes; raw wrapped errors are never printed.
package main

import "errors"

// deploymentFailureDiagnostic retains existing source-defined phases without reflecting upstream strings or capabilities.
func deploymentFailureDiagnostic(err error) string {
	if errors.Is(err, errReceiver) {
		for _, phase := range []string{"ARTIFACT_ACQUISITION", "RUNTIME_CLIENTS", "OIDC_ISSUANCE", "RECEIVER_AUTHORIZATION", "WRITE_ADMISSION", "PAGES_CREATE", "REPORT_IDENTITY", "OPERATION_REPORT"} {
			if err.Error() == errReceiver.Error()+": "+phase {
				return errReceiver.Error() + ": " + phase
			}
		}
	}
	return errReceiver.Error()
}
