"""Security surface of the shared gate K verifier.

Each test names the behaviour a line must not fork: TTL ceiling, reason codes,
accepted algorithms, verification order, cross-line rejection, fail-closed.
"""

from __future__ import annotations

import time

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fd_line_auth import (
    MAX_TTL_SECONDS,
    LineTokenRejected,
    LineTokenSettings,
    settings_from_env,
    verify_line_token,
)

ISSUER = "https://mcp.finddatatech.cloud"


@pytest.fixture(scope="module")
def keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return priv, pub


def mint(priv: str, *, line: str = "info", ttl: int = 300, **overrides) -> str:
    now = int(time.time()) - 1
    claims = {
        "iss": ISSUER,
        "aud": line,
        "source": line,
        "sub": "cust-1",
        "jti": "j-1",
        "scope": "line:read",
        "iat": now,
        "exp": now + ttl,
    }
    claims.update(overrides)
    return pyjwt.encode(claims, priv, algorithm="RS256")


def settings(pub: str, line: str = "info") -> LineTokenSettings:
    return LineTokenSettings(issuer=ISSUER, line=line, public_key_pem=pub)


def test_valid_token(keypair):
    priv, pub = keypair
    identity = verify_line_token(mint(priv), settings=settings(pub))
    assert identity.subject == "cust-1"
    assert identity.source == "info"
    assert identity.can_write is False


def test_write_scope(keypair):
    priv, pub = keypair
    identity = verify_line_token(mint(priv, scope="line:read line:write"), settings=settings(pub))
    assert identity.can_write is True


def test_cross_line_token_rejected(keypair):
    priv, pub = keypair
    token = mint(priv, line="wire")  # aud and source both say wire
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub, line="info"))
    assert exc.value.reason in {
        LineTokenRejected.WRONG_AUDIENCE,
        LineTokenRejected.WRONG_SOURCE,
    }


def test_source_mismatch_rejected(keypair):
    priv, pub = keypair
    token = mint(priv, source="wire")
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.WRONG_SOURCE


def test_expired_rejected(keypair):
    priv, pub = keypair
    now = int(time.time())
    token = mint(priv, iat=now - 1200, exp=now - 600)
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.EXPIRED


def test_ttl_ceiling(keypair):
    priv, pub = keypair
    token = mint(priv, ttl=MAX_TTL_SECONDS + 1)
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.TTL_TOO_LONG


def test_missing_jti_rejected(keypair):
    priv, pub = keypair
    token = mint(priv, jti="")
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.MISSING_CLAIM


def test_bad_signature(keypair):
    _, pub = keypair
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv2 = other.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(mint(priv2), settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.BAD_SIGNATURE


def test_not_configured_fails_closed():
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token("anything", settings=LineTokenSettings(issuer="", line="info"))
    assert exc.value.reason == LineTokenRejected.NOT_CONFIGURED


def test_empty_token_malformed(keypair):
    _, pub = keypair
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token("   ", settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.TOKEN_MALFORMED


def test_settings_from_env_prefix():
    env = {
        "FD_INFO_LINE_TOKEN_ISSUER": ISSUER,
        "FD_INFO_LINE_TOKEN_LINE": "info",
        "FD_INFO_LINE_TOKEN_PUBLIC_KEY_PEM": "pem",
    }
    s = settings_from_env(env, prefix="FD_INFO", default_line="info")
    assert s.configured
    assert s.line == "info"
    assert s.issuer == ISSUER


def test_settings_default_line_is_not_configurable_by_env_absence():
    s = settings_from_env({}, prefix="FD_INFO", default_line="info")
    assert s.line == "info"
    assert not s.configured


def test_logto_sub_carried_when_present(keypair):
    priv, pub = keypair
    ident = verify_line_token(mint(priv, logto_sub="logto-9"), settings=settings(pub))
    assert ident.logto_sub == "logto-9"


def test_logto_sub_absent_is_none(keypair):
    priv, pub = keypair
    assert verify_line_token(mint(priv), settings=settings(pub)).logto_sub is None


def test_missing_iat_rejected_even_with_long_exp(keypair):
    """`iat` 缺失不得跳过 TTL 上限：有效签名 + 十年 exp 也必须拒（旧实现放行）。"""
    priv, pub = keypair
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": ISSUER,
            "aud": "info",
            "source": "info",
            "sub": "cust-1",
            "jti": "j-1",
            "scope": "line:read",
            "exp": now + 10 * 365 * 24 * 3600,
        },
        priv,
        algorithm="RS256",
    )
    with pytest.raises(LineTokenRejected) as exc:
        verify_line_token(token, settings=settings(pub))
    assert exc.value.reason == LineTokenRejected.MISSING_CLAIM
    assert exc.value.detail == "iat"


def test_require_write_scope_blocks_read_identity():
    from fd_line_auth import LineTokenIdentity, require_write_scope

    read = LineTokenIdentity(
        subject="s", email=None, scope=("line:read",), source="erp",
        expires_at=1, jti="j", logto_sub=None,
    )
    with pytest.raises(LineTokenRejected) as exc:
        require_write_scope(read)
    assert exc.value.reason == LineTokenRejected.WRITE_SCOPE_REQUIRED


def test_require_write_scope_allows_write_identity_and_none():
    from fd_line_auth import LineTokenIdentity, require_write_scope

    write = LineTokenIdentity(
        subject="s", email=None, scope=("line:read", "line:write"), source="erp",
        expires_at=1, jti="j", logto_sub=None,
    )
    require_write_scope(write)
    require_write_scope(None)  # shared key / no gate
