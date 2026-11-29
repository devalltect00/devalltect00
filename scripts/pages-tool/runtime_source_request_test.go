// Split-source request tests preserve immutable artifact source and versioned request hash identity.
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDeploymentRuntimeSourcePins rejects malformed/downgraded runtime sources without modifying artifact evidence.
func TestDeploymentRuntimeSourcePins(t *testing.T) {
	r, _, _ := receiverFixture(t)
	before, _ := json.Marshal(r)
	if strings.Contains(string(before), "runtime_head_sha") {
		t.Fatal("legacy bytes changed")
	}
	for _, value := range []string{strings.Repeat("b", 40), "main", strings.Repeat("B", 40), strings.Repeat("b", 39), r.Stage.HeadSHA} {
		copy := r
		copy.RuntimeHeadSHA = value
		raw, _ := json.Marshal(copy)
		parsed, e := ParseDeployRequest(raw)
		valid := value == strings.Repeat("b", 40)
		if (e == nil) != valid {
			t.Fatal("runtime pin validation", value)
		}
		if valid && (parsed.RuntimeSHA() != value || parsed.Stage != r.Stage || parsed.Evidence != r.Evidence) {
			t.Fatal("artifact relabeled")
		}
	}
	if r.RuntimeSHA() != r.Stage.HeadSHA {
		t.Fatal("legacy identity changed")
	}
}
