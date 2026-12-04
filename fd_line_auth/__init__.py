"""Offline verification of FindData per-line (gate K) tokens.

One implementation for every line. A line only injects configuration (its name,
its issuer, its public key source); the security surface — TTL ceiling, reason
codes, accepted algorithms, verification order — lives here and cannot drift
per line.

Gate K token shape (minted by the registry gateway):
  iss = gateway, aud = source = <line>, exp - iat <= 600s, sub = billing principal.

Differences from the member-level (gate A) assertion are deliberate: gate K is
reusable within its TTL (no one-time jti), and it carries `source` as both the
metering attribution and the cross-line-reuse guard.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable, Protocol

__all__ = [
    "MAX_TTL_SECONDS",
    "CustomerResolver",
    "require_write_scope",
    "LineTokenIdentity",
    "LineTokenRejected",
    "LineTokenSettings",
    "env_names",
    "settings_from_env",
    "verify_line_token",
]

#: Gate K token lifetime ceiling (seconds). The gateway clamps at 600 too.
MAX_TTL_SECONDS = 600


def env_names(prefix: str) -> dict[str, str]:
    """Environment variable names for a line prefix, e.g. ``FD_INFO``.

    Kept as a function so each line wrapper exports the same four names it used
    before (``FD_<LINE>_LINE_TOKEN_*``) without hard-coding the mapping here.
    """
    p = prefix.rstrip("_").upper()
    return {
        "issuer": f"{p}_LINE_TOKEN_ISSUER",
        "line": f"{p}_LINE_TOKEN_LINE",
        "pem": f"{p}_LINE_TOKEN_PUBLIC_KEY_PEM",
        "jwks_uri": f"{p}_LINE_TOKEN_JWKS_URI",
    }


class LineTokenRejected(Exception):
    """Verification failed. ``reason`` is a stable code (assert on it, not text)."""

    NOT_CONFIGURED = "not_configured"
    TOKEN_MALFORMED = "token_malformed"
    BAD_SIGNATURE = "bad_signature"
    WRONG_ISSUER = "wrong_issuer"
    WRONG_AUDIENCE = "wrong_audience"
    WRONG_SOURCE = "wrong_source"
    EXPIRED = "expired"
    TTL_TOO_LONG = "ttl_too_long"
    MISSING_CLAIM = "missing_claim"
    #: Write tool called with a ticket that lacks ``line:write`` (read token).
    WRITE_SCOPE_REQUIRED = "write_scope_required"

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class LineTokenIdentity:
    """Verified gate K identity.

    ``subject`` is the gateway's billing-side principal (sub2api user id as a
    string), not a Logto username and not a line tenant id. Do not build a
    customer record from it.
    """

    subject: str
    email: str | None
    scope: tuple[str, ...]
    source: str
    expires_at: int
    jti: str
    #: Optional Logto sub, present on tokens minted by a gateway holding the
    #: shared Logto identity. Consumers keyed on logto_sub use it; billing-side
    #: tokens omit it and keep the sub2api-id path.
    logto_sub: str | None = None

    @property
    def can_write(self) -> bool:
        return "line:write" in self.scope


class CustomerResolver(Protocol):
    """Resolve a billing-side subject to a line customer.

    A protocol, not a DB lookup: verification stays dependency-free and the
    caller injects the store. Returning None means "no record", never
    auto-provision.
    """

    def resolve(self, subject: str) -> Any | None: ...


def require_write_scope(identity: LineTokenIdentity | None) -> None:
    """Reject a write-tool call made with a ticket lacking ``line:write``.

    ``identity is None`` means the request did not arrive on the line-ticket
    track (shared line key / no gate / non-HTTP transport): that path is a
    trusted line credential and is left unchanged. Only an explicitly verified
    gate-K ticket is constrained here.
    """
    if identity is not None and not identity.can_write:
        raise LineTokenRejected(
            LineTokenRejected.WRITE_SCOPE_REQUIRED, "line:write required"
        )


@dataclass(frozen=True)
class LineTokenSettings:
    issuer: str
    line: str
    public_key_pem: str = ""
    jwks_uri: str = ""
    algorithms: tuple[str, ...] = ("ES256", "RS256", "EdDSA")
    max_ttl_seconds: int = MAX_TTL_SECONDS

    @property
    def configured(self) -> bool:
        return bool(self.issuer and self.line and (self.jwks_uri or self.public_key_pem))


def settings_from_env(
    env: dict[str, str] | None = None,
    *,
    prefix: str,
    default_line: str,
) -> LineTokenSettings:
    """Read settings from the environment on every call (public-key rotation needs no restart)."""
    e = os.environ if env is None else env
    names = env_names(prefix)
    return LineTokenSettings(
        issuer=(e.get(names["issuer"]) or "").strip(),
        line=(e.get(names["line"]) or default_line).strip() or default_line,
        public_key_pem=(e.get(names["pem"]) or "").strip(),
        jwks_uri=(e.get(names["jwks_uri"]) or "").strip(),
    )


def verify_line_token(
    token: str,
    *,
    settings: LineTokenSettings,
    jwks_client_factory: Callable[[str], Any] | None = None,
) -> LineTokenIdentity:
    """Verify a gate K token offline. The only failure mode is ``LineTokenRejected``.

    Order is part of the contract: verify signature first (most expensive),
    then iss/aud, then TTL window, then source. No state is written — gate K
    tokens are reusable within their TTL, so there is no replay ledger here.
    """
    if not settings.configured:
        raise LineTokenRejected(LineTokenRejected.NOT_CONFIGURED, "issuer/line/key incomplete")
    if not isinstance(token, str) or not token.strip():
        raise LineTokenRejected(LineTokenRejected.TOKEN_MALFORMED, "empty token")

    try:
        import jwt as pyjwt
    except ImportError as exc:  # pragma: no cover - deployment error
        raise LineTokenRejected(LineTokenRejected.NOT_CONFIGURED, "PyJWT not installed") from exc

    key: Any
    if settings.public_key_pem:
        key = settings.public_key_pem
    elif settings.jwks_uri and jwks_client_factory is not None:
        try:
            key = jwks_client_factory(settings.jwks_uri).get_signing_key_from_jwt(token).key
        except Exception as exc:
            raise LineTokenRejected(
                LineTokenRejected.BAD_SIGNATURE, f"jwks lookup failed: {type(exc).__name__}"
            ) from exc
    else:
        raise LineTokenRejected(LineTokenRejected.NOT_CONFIGURED, "no verification key source")

    try:
        claims = pyjwt.decode(
            token,
            key,
            algorithms=list(settings.algorithms),
            issuer=settings.issuer,
            audience=settings.line,
            options={"verify_exp": True, "verify_aud": True, "verify_iss": True},
        )
    except pyjwt.ExpiredSignatureError as exc:
        raise LineTokenRejected(LineTokenRejected.EXPIRED) from exc
    except pyjwt.InvalidAudienceError as exc:
        raise LineTokenRejected(LineTokenRejected.WRONG_AUDIENCE, f"expected {settings.line}") from exc
    except pyjwt.InvalidIssuerError as exc:
        raise LineTokenRejected(LineTokenRejected.WRONG_ISSUER, f"expected {settings.issuer}") from exc
    except pyjwt.InvalidSignatureError as exc:
        # Must precede DecodeError: InvalidSignatureError is a DecodeError
        # subclass, and reporting it as token_malformed points the investigation
        # at the token format instead of the signing key.
        raise LineTokenRejected(LineTokenRejected.BAD_SIGNATURE, type(exc).__name__) from exc
    except pyjwt.DecodeError as exc:
        raise LineTokenRejected(LineTokenRejected.TOKEN_MALFORMED) from exc
    except Exception as exc:  # algorithm mismatch, etc.
        raise LineTokenRejected(LineTokenRejected.BAD_SIGNATURE, type(exc).__name__) from exc

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise LineTokenRejected(LineTokenRejected.MISSING_CLAIM, "sub")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti.strip():
        raise LineTokenRejected(LineTokenRejected.MISSING_CLAIM, "jti")
    exp = claims.get("exp")
    iat = claims.get("iat")
    if not isinstance(exp, int):
        raise LineTokenRejected(LineTokenRejected.MISSING_CLAIM, "exp")
    # iat is mandatory: without it the TTL ceiling cannot be enforced. Skipping
    # the ceiling when iat is absent let a valid-signature, 10-year-long ticket
    # through (PyJWT does not require iat).
    if not isinstance(iat, int):
        raise LineTokenRejected(LineTokenRejected.MISSING_CLAIM, "iat")

    if exp - iat > settings.max_ttl_seconds:
        raise LineTokenRejected(
            LineTokenRejected.TTL_TOO_LONG, f"{exp - iat}s > {settings.max_ttl_seconds}s"
        )

    source = claims.get("source")
    if not isinstance(source, str) or not source.strip():
        raise LineTokenRejected(LineTokenRejected.MISSING_CLAIM, "source")
    if source.strip() != settings.line:
        raise LineTokenRejected(LineTokenRejected.WRONG_SOURCE, f"expected {settings.line}")

    scope_value = claims.get("scope") or ""
    scope = tuple(str(scope_value).split()) if scope_value else ()
    email = claims.get("email")
    logto_sub = claims.get("logto_sub")
    return LineTokenIdentity(
        subject=subject.strip(),
        email=str(email) if isinstance(email, str) and email else None,
        scope=scope,
        source=source.strip(),
        expires_at=exp,
        jti=jti.strip(),
        logto_sub=(
            str(logto_sub).strip()
            if isinstance(logto_sub, str) and logto_sub.strip()
            else None
        ),
    )
