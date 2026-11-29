"""Obtain private cryptographic diagnostic evidence; never authorize or deploy Pages.

Only the fixed CMS origin receives the ephemeral signed JWT. The receipt contains
identifiers and expiry, and explicitly carries no receiver/write permission.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import time
import urllib.request

_spec = importlib.util.spec_from_file_location("oidc_preflight", Path(__file__).with_name("oidc-preflight.py"))
preflight = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preflight)
ORIGIN = "https://devalltect-cms.alwaysdata.net"
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def post_identity(release, run, token):
    """One fixed-origin TLS request: no redirects, proxies, retries or arbitrary response logging."""
    request = urllib.request.Request(ORIGIN + "/api/v1/machine/astro/recovery/" + release + "/identity",
        data=json.dumps({"run_id": run}).encode(), method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json", "Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), preflight.NoRedirect)
    with opener.open(request, timeout=25) as response:
        if response.status != 200 or response.headers.get("Content-Type", "").split(";")[0] != "application/json" or response.headers.get("Content-Encoding") not in (None, ""):
            raise ValueError("identity response rejected")
        raw = response.read(4097)
        if len(raw) > 4096:
            raise ValueError("identity response rejected")
        return preflight.parse_json(raw)


def collect(env, fetch=preflight.network_json, send=post_identity, now=None):
    """Require reviewed first-main-run context and explicit opt-in before any credential or network use."""
    expected, run = preflight.validate_context(env)
    release = env.get("ASTRO_RECOVERY_RELEASE_ID", "")
    if env.get("ASTRO_RECOVERY_PROOF_ENABLED") != "true" or not UUID.fullmatch(release):
        raise ValueError("recovery proof disabled")
    endpoint, _ = preflight.issuance_request(env.get("ACTIONS_ID_TOKEN_REQUEST_URL", ""))
    capability = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{1,16384}", capability):
        raise ValueError("request capability rejected")
    issued = fetch(endpoint, capability)
    token = issued.get("value")
    keys = fetch(preflight.JWKS)
    # Public parsing is an input sanity check only; the CMS independently verifies the signature and provider run.
    preflight.observed_identity(token, keys, expected, run, time.time() if now is None else now)
    response = send(release, run, token)
    result = response.get("data", {})
    if (set(response) != {"data"} or not isinstance(result, dict)
            or set(result) != {"scope", "id", "expires_at", "run_id", "authorization"}
            or result.get("scope") != "astro-recovery-identity-v1" or result.get("run_id") != run
            or result.get("authorization") is not False or not isinstance(result.get("id"), str)
            or not UUID.fullmatch(result["id"]) or not isinstance(result.get("expires_at"), str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", result["expires_at"])):
        raise ValueError("identity receipt rejected")
    return result


def main():
    """Write only an exclusive safe receipt; upstream exception text and JWT bytes never reach Actions logs."""
    try:
        result = collect(os.environ)
        parent = Path(os.environ["RUNNER_TEMP"])
        if not parent.is_absolute() or not parent.is_dir():
            raise ValueError("runner directory rejected")
        fd = os.open(parent / "astro-recovery-identity.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        print("ASTRO_RECOVERY_IDENTITY_VERIFIED_NO_AUTHORIZATION")
    except Exception:
        raise SystemExit("ASTRO_RECOVERY_IDENTITY_UNVERIFIED") from None


if __name__ == "__main__":
    main()
