// Bootstrap issuance host selection is distinct from the CMS's fixed signed-token issuer trust.
package main

import (
	"net/url"
	"regexp"
)

// githubEastUSBootstrap is an explicit protected-policy opt-in, not an arbitrary hostname pattern supplied by a caller.
const githubEastUSBootstrap = "github-actions-azure-eastus-v1"

// reviewedIssuanceOrigin accepts only canonical HTTPS numbered GitHub East US bootstrap hosts for the opt-in policy.
// The endpoint comes from the validated GitHub-hosted job environment, never dispatch JSON. It grants no CMS identity.
func reviewedIssuanceOrigin(policy, endpoint string) (string, error) {
	if policy != githubEastUSBootstrap {
		return policy, nil
	}
	u, e := url.Parse(endpoint)
	if e != nil || u.User != nil || u.Fragment != "" || u.Scheme != "https" || u.Host != u.Hostname() || u.Path == "" || u.Path == "/" || len(endpoint) > 4096 {
		return "", errReceiver
	}
	origin := u.Scheme + "://" + u.Host
	if !regexp.MustCompile(`^https://run-actions-[1-9][0-9]{0,2}-azure-eastus\.actions\.githubusercontent\.com$`).MatchString(origin) {
		return "", errReceiver
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return "", errReceiver
	}
	for key, values := range q {
		if key == "audience" || len(values) != 1 {
			return "", errReceiver
		}
	}
	return origin, nil
}
