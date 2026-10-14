"""Offline security smoke tests, no live GitHub requests."""
import asyncio
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from gateway.auth import OwnerOnlyGithubVerifier, build_auth

def test_fail_closed():
    with patch.dict(os.environ, {"NEXO_PUBLIC_BASE_URL": "http://localhost:8000"}, clear=True):
        try:
            build_auth()
        except RuntimeError:
            pass
        else:
            raise AssertionError("Plain HTTP was accepted")

def test_user_allowlist():
    verifier = OwnerOnlyGithubVerifier("19763762")
    async def fake_verify(_self, token):
        return SimpleNamespace(claims={"sub": token})
    with patch("fastmcp.server.auth.providers.github.GitHubTokenVerifier.verify_token", new=fake_verify):
        assert asyncio.run(verifier.verify_token("19763762")) is not None
        assert asyncio.run(verifier.verify_token("999999")) is None

def test_oauth_constructed():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "secret"
        p.write_text("x" * 24, encoding="utf-8")
        with patch.dict(os.environ, {
            "NEXO_PUBLIC_BASE_URL": "https://nexo.example.com",
            "NEXO_GITHUB_CLIENT_ID": "test-client-id",
            "NEXO_ALLOWED_GITHUB_ID": "19763762",
            "NEXO_GITHUB_CLIENT_SECRET_FILE": str(p),
        }, clear=True):
            assert build_auth() is not None

if __name__ == "__main__":
    test_fail_closed()
    test_user_allowlist()
    test_oauth_constructed()
    print("OK - fail closed, owner allowlist, OAuth provider constructed")
