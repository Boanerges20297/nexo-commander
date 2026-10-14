"""GitHub OAuth is used only for identity, not for GitHub code execution."""
import hmac
import os
from pathlib import Path
from urllib.parse import urlsplit
from fastmcp.server.auth import OAuthProxy
from fastmcp.server.auth.providers.github import GitHubTokenVerifier

class OwnerOnlyGithubVerifier(GitHubTokenVerifier):
    """Allow only the explicitly configured numeric GitHub account ID."""
    def __init__(self, allowed_id: str):
        if not allowed_id.isdecimal():
            raise ValueError("NEXO_ALLOWED_GITHUB_ID must be numeric")
        super().__init__(required_scopes=["read:user"], cache_ttl_seconds=60)
        self._allowed_id = allowed_id

    async def verify_token(self, token: str):
        result = await super().verify_token(token)
        subject = str((result.claims or {}).get("sub", "")) if result else ""
        if not hmac.compare_digest(subject, self._allowed_id):
            return None
        return result

def build_auth():
    base_url = os.environ.get("NEXO_PUBLIC_BASE_URL", "").rstrip("/")
    parts = urlsplit(base_url)
    if (parts.scheme != "https" or not parts.hostname
            or parts.username or parts.password or parts.query or parts.fragment
            or parts.path not in ("", "/")):
        raise RuntimeError("NEXO_PUBLIC_BASE_URL must be a HTTPS origin")
    client_id = os.environ.get("NEXO_GITHUB_CLIENT_ID", "").strip()
    allowed_id = os.environ.get("NEXO_ALLOWED_GITHUB_ID", "").strip()
    secret_file = Path(os.environ.get("NEXO_GITHUB_CLIENT_SECRET_FILE", "/run/secrets/github_oauth"))
    if not client_id or not allowed_id or not secret_file.is_file():
        raise RuntimeError("GitHub OAuth client ID, authorized user ID and secret file required")
    secret = secret_file.read_text(encoding="utf-8").strip()
    if len(secret) < 20:
        raise RuntimeError("GitHub OAuth secret missing or invalid")
    return OAuthProxy(
        upstream_authorization_endpoint="https://github.com/login/oauth/authorize",
        upstream_token_endpoint="https://github.com/login/oauth/access_token",
        upstream_client_id=client_id,
        upstream_client_secret=secret,
        token_verifier=OwnerOnlyGithubVerifier(allowed_id),
        base_url=base_url,
        redirect_path="/auth/callback",
        required_scopes=["read:user"],
        forward_resource=False,
        require_authorization_consent=True,
        enable_cimd=True,
    )
