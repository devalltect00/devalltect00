"""Pure recovery-proof tests never contact CMS/GitHub or use a real JWT."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock
import test_oidc_preflight as fixtures

SPEC=importlib.util.spec_from_file_location("oidc_recovery",Path(__file__).resolve().parents[1]/"content"/"oidc-recovery-proof.py")
PROOF=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROOF)
RELEASE="11111111-1111-4111-8111-111111111111"
IDENTITY="22222222-2222-4222-8222-222222222222"


def environment():
    """Enable a synthetic scoped diagnostic without enabling any publisher."""
    env=fixtures.environment()
    env.update(ASTRO_RECOVERY_RELEASE_ID=RELEASE,ASTRO_RECOVERY_PROOF_ENABLED="true")
    return env


def receipt():
    """Return a non-permission server receipt, never a receiver grant."""
    return {"data":{"scope":"astro-recovery-identity-v1","id":IDENTITY,"run_id":"77","expires_at":"2027-01-15T08:05:00Z","authorization":False}}


class RecoveryProofTests(unittest.TestCase):
    """Guard explicit opt-in, fixed purpose, private token transport and bounded response shape."""
    def fetch(self,url,bearer=None):
        """Separate issuer capability and public-key reads using in-memory fixtures only."""
        if url==PROOF.preflight.JWKS:
            self.assertIsNone(bearer)
            return {"keys":[{"kid":"public-fixture-key","kty":"RSA","alg":"RS256","use":"sig"}]}
        self.assertEqual(bearer,"synthetic-private-request-canary")
        return {"value":fixtures.jwt()}

    def test_valid_proof_never_returns_jwt_or_permission(self):
        calls=[]
        result=PROOF.collect(environment(),fetch=self.fetch,send=lambda *args:calls.append(args) or receipt(),now=fixtures.NOW)
        self.assertEqual(calls,[(RELEASE,"77",fixtures.jwt())])
        self.assertEqual(result,receipt()["data"])
        self.assertNotIn(fixtures.jwt(),json.dumps(result))
        self.assertFalse(result["authorization"])

    def test_disabled_or_invalid_scope_fails_before_credentials(self):
        class Guarded(dict):
            """Any credential read before the opt-in gate fails the test."""
            def get(self,key,default=None):
                if key.startswith("ACTIONS_"):
                    raise AssertionError("credential before scope guard")
                return super().get(key,default)
        for patch in [{"ASTRO_RECOVERY_PROOF_ENABLED":"false"},{"ASTRO_RECOVERY_RELEASE_ID":"caller/path"},{"GITHUB_REF":"refs/heads/other"}]:
            with self.subTest(patch=patch):
                env=environment();env.update(patch)
                with self.assertRaises(ValueError):
                    PROOF.collect(Guarded(env),fetch=lambda *args:self.fail("network before guard"))

    def test_bad_receipts_cannot_be_reinterpreted_as_permission(self):
        for key,value in [("scope","astro-receiver-authorization-v1"),("authorization",True),("id","bad"),("run_id","78"),("expires_at","tomorrow"),("token",fixtures.jwt())]:
            with self.subTest(key=key):
                response=receipt();response["data"][key]=value
                with self.assertRaises(ValueError):
                    PROOF.collect(environment(),fetch=self.fetch,send=lambda *args:response,now=fixtures.NOW)

    def test_untrusted_issuer_claims_never_reach_cms(self):
        for key,value in [("workflow_ref","foreign"),("run_attempt","2"),("sha","b"*40),("sub","foreign")]:
            with self.subTest(key=key):
                claims=fixtures.claims();claims[key]=value
                def fetch(url,bearer=None):
                    return self.fetch(url,bearer) if url==PROOF.preflight.JWKS else {"value":fixtures.jwt(payload=claims)}
                with self.assertRaises(ValueError):
                    PROOF.collect(environment(),fetch=fetch,send=lambda *args:self.fail("invalid identity sent"),now=fixtures.NOW)

    def test_cli_failure_hides_all_upstream_canaries(self):
        with mock.patch.object(PROOF,"collect",side_effect=ValueError("PRIVATE_JWT_AND_CAPABILITY")):
            with self.assertRaises(SystemExit) as failure:
                PROOF.main()
        self.assertEqual(str(failure.exception),"ASTRO_RECOVERY_IDENTITY_UNVERIFIED")


if __name__=="__main__":
    unittest.main()
