"""PRA-452: the OIDC callback authenticates only on a verified RS256 ID token.

The callback runs the real ``validate_id_token`` and user provisioning; only the
network edges (discovery, token exchange, JWKS fetch) are stubbed. A token the
verifier refuses must end in the generic ``sso_failed`` redirect with no Praxis
tokens issued and no account created.
"""

import base64
import json
import logging
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from jwt.algorithms import RSAAlgorithm

from app.db.models import OIDCLoginState, OIDCProvider, User
from app.services import oidc_service
from app.services.oidc_service import OIDCService

ISSUER = "https://idp.example.com/realms/praxis"
CLIENT_ID = "praxis-client"
NONCE = "callback-nonce"
STATE = "callback-state"
KID = "kid-callback"
REDIRECT_URI = "https://praxis.example.com/api/backend/auth/oidc/callback"
SUBJECT = "idp-subject-452"
DISCOVERY = {
    "issuer": ISSUER,
    "token_endpoint": "https://idp.example.com/token",
    "jwks_uri": "https://idp.example.com/certs",
}


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _claims(**overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "nonce": NONCE,
        "email": "sso-user-452@example.com",
        "email_verified": True,
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return claims


def _sign(claims, key, algorithm="RS256"):
    return jwt.encode(claims, key, algorithm=algorithm, headers={"kid": KID})


def _sign_json_payload(claims, key):
    """Sign a payload with plain ``json.dumps``, so values such as NaN, huge
    integers and escaped lone surrogates reach the verifier as written."""
    header = json.dumps({"alg": "RS256", "typ": "JWT", "kid": KID}).encode()
    body = json.dumps(claims).encode("ascii")
    signing_input = (
        base64.urlsafe_b64encode(header).rstrip(b"=")
        + b"."
        + base64.urlsafe_b64encode(body).rstrip(b"=")
    )
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return (
        signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")
    ).decode("ascii")


def _unsigned(claims):
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'none', 'typ': 'JWT', 'kid': KID})}.{part(claims)}."


@pytest.fixture
def callback(client, db, seed_roles, signing_key, monkeypatch):
    """Drive ``/auth/oidc/callback`` with a chosen ID token; return the response."""
    provider = OIDCProvider(
        name="Callback IdP",
        discovery_url="https://idp.example.com",
        client_id=CLIENT_ID,
        client_secret="shh",
        role_claim="roles",
        enabled=True,
    )
    db.add(provider)
    db.flush()
    db.add(
        OIDCLoginState(
            state=STATE,
            nonce=NONCE,
            provider_id=provider.id,
            redirect_uri=REDIRECT_URI,
            expires_at=datetime.utcnow() + timedelta(minutes=5),
        )
    )
    db.flush()

    jwk = json.loads(RSAAlgorithm.to_jwk(signing_key.public_key()))
    jwk.update({"kid": KID, "use": "sig", "alg": "RS256"})

    jwks_document = {"keys": [jwk]}

    class JWKSResponse:
        @staticmethod
        def json():
            return jwks_document

    async def fake_get_async(_url, **_kwargs):
        return JWKSResponse()

    async def fake_discover(_self, _url):
        return DISCOVERY

    monkeypatch.setattr(oidc_service.outbound_http_guard, "get_async", fake_get_async)
    monkeypatch.setattr(OIDCService, "discover", fake_discover)

    def _run(id_token, access_token="opaque-access-token", jwks=None):
        if jwks is not None:
            jwks_document.clear()
            if isinstance(jwks, dict):
                jwks_document.update(jwks)
            else:
                # Replace the document wholesale for non-object payloads.
                monkeypatch.setattr(JWKSResponse, "json", lambda _self: jwks)

        async def fake_exchange(_self, *_args, **_kwargs):
            return {"id_token": id_token, "access_token": access_token}

        monkeypatch.setattr(OIDCService, "exchange_code", fake_exchange)
        return client.get(
            "/auth/oidc/callback",
            params={"code": "auth-code", "state": STATE},
            follow_redirects=False,
        )

    return _run


def _assert_refused(response, db):
    assert response.status_code == 302
    location = urlparse(response.headers["location"])
    assert parse_qs(location.query) == {"oidc_error": ["sso_failed"]}
    assert "oidc_token" not in location.fragment
    assert db.query(User).filter(User.oidc_sub == SUBJECT).count() == 0


def test_valid_rs256_token_signs_the_user_in(callback, db, signing_key):
    response = callback(_sign(_claims(), signing_key))

    assert response.status_code == 302
    fragment = parse_qs(urlparse(response.headers["location"]).fragment)
    assert fragment["oidc_token"] and fragment["oidc_refresh"]
    user = db.query(User).filter(User.oidc_sub == SUBJECT).one()
    assert user.oidc_issuer == ISSUER


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.example.com"},
        {"aud": "another-client"},
        {"exp": int(time.time()) - 60},
        {"nonce": "replayed-nonce"},
    ],
    ids=["issuer", "audience", "expired", "nonce"],
)
def test_token_with_a_bad_claim_is_refused(callback, db, signing_key, overrides):
    _assert_refused(callback(_sign(_claims(**overrides), signing_key)), db)


@pytest.mark.parametrize("algorithm", ["RS384", "RS512"])
def test_non_rs256_signature_algorithm_is_refused(callback, db, signing_key, algorithm):
    _assert_refused(callback(_sign(_claims(), signing_key, algorithm)), db)


def test_unsigned_token_is_refused(callback, db):
    _assert_refused(callback(_unsigned(_claims())), db)


def test_token_signed_by_an_unpublished_key_is_refused(callback, db):
    forged = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _assert_refused(callback(_sign(_claims(), forged)), db)


def test_malformed_id_token_is_refused(callback, db):
    _assert_refused(callback("not-a-jwt"), db)


def test_hs256_token_is_refused(callback, db):
    secret = secrets.token_urlsafe(48)
    token = jwt.encode(_claims(), secret, algorithm="HS256", headers={"kid": KID})
    _assert_refused(callback(token), db)


@pytest.mark.parametrize(
    "access_token", [12345, ["x"], {"a": 1}, True], ids=["int", "list", "obj", "bool"]
)
def test_non_string_access_token_is_refused_not_an_error(
    callback, db, signing_key, access_token
):
    token = _sign(_claims(), signing_key)
    _assert_refused(callback(token, access_token=access_token), db)


@pytest.mark.parametrize(
    "at_hash",
    ["caf\u00e9", "\ud800", 12345, ["x"]],
    ids=["accent", "lone-surrogate", "int", "list"],
)
def test_malformed_at_hash_is_refused_not_an_error(callback, db, signing_key, at_hash):
    claims = _claims()
    claims["at_hash"] = at_hash
    token = _sign_json_payload(claims, signing_key)
    _assert_refused(callback(token, access_token="opaque-access-token"), db)


@pytest.mark.parametrize(
    "id_token", [{"a": 1}, 12345, ["x"]], ids=["obj", "int", "list"]
)
def test_non_string_id_token_is_refused_not_an_error(callback, db, id_token):
    _assert_refused(callback(id_token), db)


@pytest.mark.parametrize(
    "jwks",
    [{"keys": "abc"}, {"keys": {"kid": KID}}, {"keys": None}, {}, ["keys"]],
    ids=["string", "object", "null", "empty", "list"],
)
def test_malformed_jwks_is_refused_not_an_error(callback, db, signing_key, jwks):
    token = _sign(_claims(), signing_key)
    _assert_refused(callback(token, jwks=jwks), db)


def test_future_numeric_iat_still_signs_in(callback, db, signing_key):
    response = callback(_sign(_claims(iat=int(time.time()) + 3600), signing_key))
    assert "oidc_token" in urlparse(response.headers["location"]).fragment


def test_malformed_iat_is_refused(callback, db, signing_key):
    claims = _claims()
    claims["iat"] = "yesterday"
    _assert_refused(callback(_sign(claims, signing_key)), db)


SENTINEL = "s3ntinel-claim-value-must-not-leak"


@pytest.mark.parametrize(
    "raised",
    [
        jwt.InvalidTokenError(SENTINEL),
        jwt.InvalidSignatureError(SENTINEL),
        jwt.DecodeError(SENTINEL),
        ValueError(SENTINEL),
        KeyError(SENTINEL),
    ],
    ids=lambda e: type(e).__name__,
)
def test_verifier_detail_never_reaches_the_log_or_redirect(
    callback, db, signing_key, monkeypatch, caplog, raised
):
    def boom(*_args, **_kwargs):
        raise raised

    monkeypatch.setattr(oidc_service.jwt, "decode", boom)
    with caplog.at_level(logging.DEBUG):
        response = callback(_sign(_claims(), signing_key))

    _assert_refused(response, db)
    assert any("OIDC callback error" in r.getMessage() for r in caplog.records)
    assert SENTINEL not in caplog.text
    assert SENTINEL not in response.headers["location"]
    for record in caplog.records:
        assert SENTINEL not in record.getMessage()
        assert record.exc_info is None


@pytest.mark.parametrize("iat", [10**400, 1e300], ids=["huge-int", "huge-float"])
def test_iat_beyond_the_float_range_still_signs_in(callback, db, signing_key, iat):
    claims = _claims()
    claims["iat"] = iat
    response = callback(_sign_json_payload(claims, signing_key))
    assert "oidc_token" in urlparse(response.headers["location"]).fragment


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize(
    "value",
    [
        float("inf"),
        float("-inf"),
        float("nan"),
        "soon",
        "4102444800",
        [1],
        {"t": 1},
        True,
    ],
    ids=["inf", "-inf", "nan", "text", "numeric-string", "list", "object", "bool"],
)
def test_malformed_date_claim_is_refused_not_an_error(
    callback, db, signing_key, claim, value
):
    claims = _claims()
    claims[claim] = value
    _assert_refused(callback(_sign_json_payload(claims, signing_key)), db)


def test_nbf_beyond_the_float_range_is_refused(callback, db, signing_key):
    claims = _claims()
    claims["nbf"] = 10**400
    _assert_refused(callback(_sign_json_payload(claims, signing_key)), db)


@pytest.mark.parametrize(
    "token",
    ["\u00e9.a.b", "a.\u00e9.b", "\ud800.a.b", "a.b.\ud800"],
    ids=["header", "payload", "lone-header", "lone-signature"],
)
def test_non_ascii_id_token_is_refused_not_an_error(callback, db, token):
    _assert_refused(callback(token), db)


def test_valid_token_with_a_non_ascii_suffix_is_refused(callback, db, signing_key):
    _assert_refused(callback(_sign(_claims(), signing_key) + "\u00e9"), db)
