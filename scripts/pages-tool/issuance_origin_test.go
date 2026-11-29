// Bootstrap fixtures are synthetic and never acquire a live token or contact a provider.
package main

import (
	"strings"
	"testing"
)

// TestReviewedIssuanceOrigin bounds the explicit regional family and preserves legacy exact-pin behavior.
func TestReviewedIssuanceOrigin(t *testing.T) {
	for _, id := range []string{"1", "3", "999"} {
		endpoint := "https://run-actions-" + id + "-azure-eastus.actions.githubusercontent.com/issue?api-version=2.0"
		origin, e := reviewedIssuanceOrigin(githubEastUSBootstrap, endpoint)
		if e != nil || origin == "" {
			t.Fatal("valid job bootstrap denied")
		}
		c, e := workflowOIDCAt(origin, endpoint, "fixture-capability", "https://github.com/example", false)
		if e != nil {
			t.Fatal(e)
		}
		c.close()
	}
	for _, endpoint := range []string{
		"https://run-actions-0-azure-eastus.actions.githubusercontent.com/issue",
		"https://run-actions-01-azure-eastus.actions.githubusercontent.com/issue",
		"https://run-actions-1000-azure-eastus.actions.githubusercontent.com/issue",
		"https://run-actions-1-azure-westus.actions.githubusercontent.com/issue",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com.evil.example/issue",
		"https://RUN-ACTIONS-1-azure-eastus.actions.githubusercontent.com/issue",
		"http://run-actions-1-azure-eastus.actions.githubusercontent.com/issue",
		"https://user@run-actions-1-azure-eastus.actions.githubusercontent.com/issue",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com:443/issue",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com/issue#fragment",
		"https://127.0.0.1/issue", "https://[::1]/issue",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com/",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com/issue?audience=other",
		"https://run-actions-1-azure-eastus.actions.githubusercontent.com/issue?api-version=1&api-version=2",
		strings.Repeat("x", 4097),
	} {
		if origin, e := reviewedIssuanceOrigin(githubEastUSBootstrap, endpoint); e == nil || origin != "" {
			t.Fatal("unsafe bootstrap admitted")
		}
	}
	fixed := "https://runner.actions.githubusercontent.com"
	if origin, e := reviewedIssuanceOrigin(fixed, "ignored"); e != nil || origin != fixed {
		t.Fatal("legacy exact pin changed")
	}
	if _, e := workflowOIDCAt(fixed, "https://run-actions-3-azure-eastus.actions.githubusercontent.com/issue", "fixture-capability", "https://github.com/example", false); e == nil {
		t.Fatal("legacy pin silently widened")
	}
}

// TestBootstrapGuardBeforeCredentialRead ensures invalid bootstrap metadata cannot make a credential available to a transport.
func TestBootstrapGuardBeforeCredentialRead(t *testing.T) {
	r, _, _ := receiverFixture(t)
	p, values := runtimeFixture(r)
	values["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://evil.example/issue"
	reads := 0
	_, e := newWorkflowOIDC(p, githubEastUSBootstrap, func(key string) string {
		if key == "ACTIONS_ID_TOKEN_REQUEST_TOKEN" {
			reads++
			return "fixture"
		}
		return values[key]
	})
	if e != errReceiver || reads != 0 {
		t.Fatal("credential read before bootstrap guard")
	}
}

// TestReviewedBootstrapConstructor checks the real constructor with changing job hosts and repeated source guards.
func TestReviewedBootstrapConstructor(t *testing.T) {
	for _, kind := range []string{"host-1", "host-3", "wrong-code", "wrong-workflow", "rerun", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			r, _, _ := receiverFixture(t)
			p, values := runtimeFixture(r)
			host := "1"
			if kind == "host-3" {
				host = "3"
			}
			values["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://run-actions-" + host + "-azure-eastus.actions.githubusercontent.com/issue?api-version=2.0"
			switch kind {
			case "wrong-code":
				values["GITHUB_SHA"] = strings.Repeat("f", 40)
			case "wrong-workflow":
				values["GITHUB_WORKFLOW_REF"] = "example/homepage/.github/workflows/other.yml@refs/heads/main"
			case "rerun":
				values["GITHUB_RUN_ATTEMPT"] = "2"
			case "disabled":
				values["CMS_DEPLOY_ENABLED"] = "false"
			}
			reads := 0
			c, e := newWorkflowOIDC(p, githubEastUSBootstrap, func(key string) string {
				if key == "ACTIONS_ID_TOKEN_REQUEST_TOKEN" {
					reads++
					return "fixture-capability"
				}
				return values[key]
			})
			valid := kind == "host-1" || kind == "host-3"
			if (e == nil) != valid || (reads == 1) != valid {
				t.Fatal("source/context guard or bootstrap selection failed")
			}
			if valid {
				defer c.close()
				if !strings.HasPrefix(c.endpoint, "https://run-actions-"+host+"-azure-eastus.actions.githubusercontent.com/issue?") || !strings.Contains(c.endpoint, "audience=https%3A%2F%2Fgithub.com%2Fexample") {
					t.Fatal("wrong transport destination/audience")
				}
			}
		})
	}
}
