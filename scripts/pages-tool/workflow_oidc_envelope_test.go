// Synthetic provider-envelope cases never request live credentials.
package main

import (
	"strings"
	"testing"
)

// TestWorkflowTokenEnvelope accepts bounded optional metadata while retaining duplicate/type/injection/resource rejection.
func TestWorkflowTokenEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"value", `{"value":"a.b.c"}`, true}, {"count", `{"count":5,"value":"a.b.c"}`, true}, {"zero", `{"value":"a.b.c","count":0}`, true}, {"max", `{"value":"a.b.c","count":32768}`, true},
		{"negative", `{"value":"a.b.c","count":-1}`, false}, {"count-large", `{"value":"a.b.c","count":32769}`, false}, {"fraction", `{"value":"a.b.c","count":1.5}`, false}, {"count-string", `{"value":"a.b.c","count":"5"}`, false}, {"null", `{"value":"a.b.c","count":null}`, false}, {"boolean", `{"value":"a.b.c","count":true}`, false}, {"duplicate-count", `{"value":"a.b.c","count":5,"count":5}`, false}, {"duplicate-value", `{"value":"a.b.c","value":"d.e.f"}`, false}, {"unknown", `{"value":"a.b.c","other":true}`, false}, {"missing", `{"count":5}`, false}, {"token-null", `{"value":null}`, false}, {"injection", `{"value":"a.b.c\r\nInjected:1"}`, false}, {"token-large", `{"value":"` + strings.Repeat("a", 16385) + `.b.c"}`, false}, {"body-large", strings.Repeat(" ", 32769), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, e := parseWorkflowToken([]byte(tc.raw))
			if (e == nil) != tc.ok || !tc.ok && token != "" {
				t.Fatal("unsafe issuance parsing")
			}
		})
	}
}
