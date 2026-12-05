"""PRA-452: OIDC ID token verification (RS256 only, issuer and audience bound).

These tests sign real tokens with generated keys and run them through
``OIDCService.validate_id_token`` with only the JWKS fetch stubbed, so the
algorithm policy, claim requirements, key selection and ``at_hash`` binding are
exercised by the real verifier rather than by a mocked ``decode``.
"""

import base64
import hashlib
import json
import math
import secrets
import time

import jwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from jwt.algorithms import RSAAlgorithm

from app.db.models import OIDCProvider
from app.services import oidc_service
from app.services.oidc_service import OIDCError, OIDCService

ISSUER = "https://idp.example.com/realms/praxis"
CLIENT_ID = "praxis-client"
NONCE = "expected-nonce"
KID = "kid-1"
SENTINEL = "s3ntinel-claim-value-must-not-leak"
DISCOVERY = {"jwks_uri": "https://idp.example.com/certs", "issuer": ISSUER}


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(private_key, kid=KID):
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


def _claims(**overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "nonce": NONCE,
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def _sign(claims, key, algorithm="RS256", kid=KID):
    return jwt.encode(claims, key, algorithm=algorithm, headers={"kid": kid})


def _sign_json_payload(claims, key):
    """Sign a payload with plain ``json.dumps``, which escapes a lone surrogate
    that PyJWT then decodes back into a str that cannot be encoded."""
    payload = json.dumps(claims).encode("ascii")
    header = json.dumps({"alg": "RS256", "typ": "JWT", "kid": KID}).encode()
    signing_input = (
        base64.urlsafe_b64encode(header).rstrip(b"=")
        + b"."
        + base64.urlsafe_b64encode(payload).rstrip(b"=")
    )
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return (
        signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")
    ).decode("ascii")


def _at_hash(access_token):
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode("ascii")


@pytest.fixture
def provider(db):
    p = OIDCProvider(
        name="Test IdP",
        discovery_url="https://idp.example.com",
        client_id=CLIENT_ID,
        client_secret="shh",
        role_claim="roles",
        enabled=True,
    )
    db.add(p)
    db.flush()
    return p


_PUBLISH_SIGNING_KEY = object()


@pytest.fixture
def serve_jwks(monkeypatch, signing_key):
    """Stub the guarded JWKS fetch. Defaults to publishing ``signing_key``."""

    def _serve(document=_PUBLISH_SIGNING_KEY):
        payload = (
            {"keys": [_jwk(signing_key)]}
            if document is _PUBLISH_SIGNING_KEY
            else document
        )

        class Response:
            @staticmethod
            def json():
                return payload

        async def fake_get_async(_url, **_kwargs):
            return Response()

        monkeypatch.setattr(
            oidc_service.outbound_http_guard, "get_async", fake_get_async
        )

    _serve()
    return _serve


async def _validate(
    db, provider, token, access_token=None, nonce=NONCE, discovery=None
):
    if discovery is None:
        discovery = dict(DISCOVERY)
    return await OIDCService(db).validate_id_token(
        token, provider, discovery, nonce, access_token
    )


@pytest.mark.asyncio
async def test_valid_rs256_token_returns_claims(db, provider, serve_jwks, signing_key):
    claims = await _validate(db, provider, _sign(_claims(), signing_key))
    assert claims["sub"] == "user-1"
    assert claims["iss"] == ISSUER


@pytest.mark.asyncio
async def test_audience_list_containing_client_id_is_accepted(
    db, provider, serve_jwks, signing_key
):
    token = _sign(_claims(aud=["other-client", CLIENT_ID]), signing_key)
    claims = await _validate(db, provider, token)
    assert claims["sub"] == "user-1"


# --- algorithm policy: RS256 only ---


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ["RS384", "RS512", "PS256"])
async def test_other_rsa_algorithms_are_rejected(
    db, provider, serve_jwks, signing_key, algorithm
):
    token = _sign(_claims(), signing_key, algorithm=algorithm)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_hs256_token_is_rejected(db, provider, serve_jwks):
    secret = secrets.token_urlsafe(48)
    token = jwt.encode(_claims(), secret, algorithm="HS256", headers={"kid": KID})
    with pytest.raises(OIDCError, match="algorithm not allowed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_unsigned_alg_none_token_is_rejected(db, provider, serve_jwks):
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    token = f"{part({'alg': 'none', 'typ': 'JWT', 'kid': KID})}.{part(_claims())}."
    with pytest.raises(OIDCError, match="algorithm not allowed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_es256_token_is_rejected(db, provider, serve_jwks):
    ec_key = ec.generate_private_key(ec.SECP256R1())
    token = _sign(_claims(), ec_key, algorithm="ES256")
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


# --- issuer and audience ---


@pytest.mark.asyncio
async def test_wrong_issuer_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(iss="https://evil.example.com"), signing_key)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_wrong_audience_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(aud="some-other-client"), signing_key)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["iss", "aud", "exp"])
async def test_token_missing_a_required_claim_is_rejected(
    db, provider, serve_jwks, signing_key, claim
):
    token = _sign(_claims(**{claim: None}), signing_key)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
@pytest.mark.parametrize("issuer", [None, ""])
async def test_discovery_document_without_issuer_fails_closed(
    db, provider, serve_jwks, signing_key, issuer
):
    discovery = {"jwks_uri": DISCOVERY["jwks_uri"], "issuer": issuer}
    with pytest.raises(OIDCError, match="no issuer"):
        await _validate(
            db, provider, _sign(_claims(), signing_key), discovery=discovery
        )


# --- dates ---


@pytest.mark.asyncio
async def test_expired_token_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(exp=int(time.time()) - 5), signing_key)
    with pytest.raises(OIDCError, match="expired"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_token_not_yet_valid_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(nbf=int(time.time()) + 600), signing_key)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
@pytest.mark.parametrize("offset", [-3600, 0, 3600, 10 * 365 * 86400])
async def test_numeric_iat_is_accepted_without_a_future_cutoff(
    db, provider, serve_jwks, signing_key, offset
):
    token = _sign(_claims(iat=int(time.time()) + offset), signing_key)
    claims = await _validate(db, provider, token)
    assert claims["sub"] == "user-1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "iat", [10**400, -(10**400), 1e300], ids=["huge", "-huge", "float"]
)
async def test_iat_beyond_the_float_range_is_a_number_not_an_error(
    db, provider, serve_jwks, signing_key, iat
):
    """An int is never converted to a float to be checked, so none overflows."""
    claims = _claims()
    claims["iat"] = iat
    token = _sign_json_payload(claims, signing_key)
    assert (await _validate(db, provider, token))["sub"] == "user-1"


@pytest.mark.asyncio
async def test_fractional_iat_is_accepted(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(iat=time.time() + 5.5), signing_key)
    assert (await _validate(db, provider, token))["sub"] == "user-1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "iat",
    ["yesterday", "1700000000", True, None, [1], {"t": 1}, math.nan, math.inf],
    ids=["text", "numeric-string", "bool", "null", "list", "object", "nan", "inf"],
)
async def test_present_but_malformed_iat_is_rejected(
    db, provider, serve_jwks, signing_key, iat
):
    claims = _claims()
    claims["iat"] = iat
    with pytest.raises(OIDCError, match="date claim invalid"):
        await _validate(db, provider, _sign(claims, signing_key))


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["exp", "nbf"])
@pytest.mark.parametrize(
    "value",
    [math.inf, -math.inf, math.nan, "soon", "4102444800", [1], {"t": 1}, True],
    ids=["inf", "-inf", "nan", "text", "numeric-string", "list", "object", "bool"],
)
async def test_malformed_exp_or_nbf_is_rejected_by_the_error_path(
    db, provider, serve_jwks, signing_key, claim, value
):
    claims = _claims()
    claims[claim] = value
    token = _sign_json_payload(claims, signing_key)
    with pytest.raises(OIDCError, match="^ID token validation failed: "):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_exp_beyond_the_float_range_is_far_future_not_an_error(
    db, provider, serve_jwks, signing_key
):
    claims = _claims()
    claims["exp"] = 10**400
    token = _sign_json_payload(claims, signing_key)
    assert (await _validate(db, provider, token))["sub"] == "user-1"


@pytest.mark.asyncio
async def test_nbf_beyond_the_float_range_is_not_yet_valid(
    db, provider, serve_jwks, signing_key
):
    claims = _claims()
    claims["nbf"] = 10**400
    token = _sign_json_payload(claims, signing_key)
    with pytest.raises(OIDCError, match="token not yet valid"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_date_claim_overflow_is_a_fixed_category(
    db, provider, serve_jwks, signing_key, monkeypatch
):
    def boom(*_args, **_kwargs):
        raise OverflowError(SENTINEL)

    monkeypatch.setattr(oidc_service.jwt, "decode", boom)
    with pytest.raises(OIDCError) as caught:
        await _validate(db, provider, _sign(_claims(), signing_key))

    assert str(caught.value) == "ID token validation failed: date claim invalid"
    assert caught.value.__cause__ is None


@pytest.mark.asyncio
async def test_token_without_iat_is_accepted(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(iat=None), signing_key)
    assert (await _validate(db, provider, token))["sub"] == "user-1"


# --- keys ---


@pytest.mark.asyncio
async def test_signature_from_a_different_key_is_rejected(
    db, provider, serve_jwks, other_key
):
    token = _sign(_claims(), other_key)
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_unknown_kid_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(), signing_key, kid="rotated-away")
    with pytest.raises(OIDCError, match="matching key"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_non_rsa_jwk_for_the_kid_is_rejected(
    db, provider, serve_jwks, signing_key
):
    serve_jwks({"keys": [{"kid": KID, "kty": "oct", "k": "c2VjcmV0"}]})
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, _sign(_claims(), signing_key))


@pytest.mark.asyncio
async def test_incomplete_rsa_jwk_is_rejected(db, provider, serve_jwks, signing_key):
    serve_jwks({"keys": [{"kid": KID, "kty": "RSA", "alg": "RS256"}]})
    with pytest.raises(OIDCError, match="ID token validation failed"):
        await _validate(db, provider, _sign(_claims(), signing_key))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        [],
        "keys",
        None,
        {},
        {"keys": None},
        {"keys": "abc"},
        {"keys": {"kid": KID}},
        {"keys": 7},
    ],
)
async def test_malformed_jwks_document_is_rejected(
    db, provider, serve_jwks, signing_key, document
):
    serve_jwks(document)
    with pytest.raises(OIDCError, match="JWKS document is malformed"):
        await _validate(db, provider, _sign(_claims(), signing_key))


@pytest.mark.asyncio
async def test_jwks_entries_that_are_not_objects_match_no_key(
    db, provider, serve_jwks, signing_key
):
    serve_jwks({"keys": ["not-an-object", 3, None]})
    with pytest.raises(OIDCError, match="matching key"):
        await _validate(db, provider, _sign(_claims(), signing_key))


@pytest.mark.asyncio
async def test_unparseable_jwks_body_is_rejected(
    db, provider, monkeypatch, signing_key
):
    class Response:
        @staticmethod
        def json():
            raise json.JSONDecodeError("Expecting value", "<html>", 0)

    async def fake_get_async(_url, **_kwargs):
        return Response()

    monkeypatch.setattr(oidc_service.outbound_http_guard, "get_async", fake_get_async)
    with pytest.raises(OIDCError, match="JWKS document is malformed"):
        await _validate(db, provider, _sign(_claims(), signing_key))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token", ["not-a-jwt", "a.b.c", "", None, 12345, {"a": 1}, b"a.b.c", ["x"]]
)
async def test_malformed_token_is_rejected(db, provider, serve_jwks, token):
    with pytest.raises(OIDCError, match="ID token validation failed: token malformed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token",
    [
        "\u00e9.a.b",
        "a.\u00e9.b",
        "a.b.\u00e9",
        "\ud800.a.b",
        "a.b.\ud800",
    ],
    ids=["header", "payload", "signature", "lone-header", "lone-signature"],
)
async def test_non_ascii_token_is_refused_before_the_verifier(
    db, provider, serve_jwks, monkeypatch, token
):
    def must_not_run(*_args, **_kwargs):
        raise AssertionError("verifier reached with a non-ASCII token")

    monkeypatch.setattr(oidc_service.jwt, "get_unverified_header", must_not_run)
    monkeypatch.setattr(oidc_service.jwt, "decode", must_not_run)
    with pytest.raises(OIDCError, match="ID token validation failed: token malformed"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_valid_token_with_a_non_ascii_suffix_is_refused(
    db, provider, serve_jwks, signing_key
):
    token = _sign(_claims(), signing_key) + "\u00e9"
    with pytest.raises(OIDCError, match="token malformed"):
        await _validate(db, provider, token)


# --- nonce and at_hash ---


@pytest.mark.asyncio
async def test_nonce_mismatch_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(nonce="another-nonce"), signing_key)
    with pytest.raises(OIDCError, match="Nonce mismatch"):
        await _validate(db, provider, token)


@pytest.mark.asyncio
async def test_matching_at_hash_is_accepted(db, provider, serve_jwks, signing_key):
    access_token = "keycloak-access-token"
    token = _sign(_claims(at_hash=_at_hash(access_token)), signing_key)
    claims = await _validate(db, provider, token, access_token=access_token)
    assert claims["sub"] == "user-1"


@pytest.mark.asyncio
async def test_mismatched_at_hash_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(at_hash=_at_hash("one-access-token")), signing_key)
    with pytest.raises(OIDCError, match="at_hash"):
        await _validate(db, provider, token, access_token="a-different-token")


@pytest.mark.asyncio
async def test_at_hash_without_an_access_token_is_rejected(
    db, provider, serve_jwks, signing_key
):
    token = _sign(_claims(at_hash=_at_hash("one-access-token")), signing_key)
    with pytest.raises(OIDCError, match="at_hash"):
        await _validate(db, provider, token, access_token=None)


@pytest.mark.asyncio
async def test_non_string_at_hash_is_rejected(db, provider, serve_jwks, signing_key):
    token = _sign(_claims(at_hash=12345), signing_key)
    with pytest.raises(OIDCError, match="at_hash"):
        await _validate(db, provider, token, access_token="access-token")


@pytest.mark.asyncio
async def test_token_without_at_hash_ignores_the_access_token(
    db, provider, serve_jwks, signing_key
):
    token = _sign(_claims(), signing_key)
    claims = await _validate(db, provider, token, access_token="access-token")
    assert claims["sub"] == "user-1"


@pytest.mark.asyncio
@pytest.mark.parametrize("access_token", [12345, b"bytes-token", ["x"], {"a": 1}, True])
async def test_non_string_access_token_is_rejected(
    db, provider, serve_jwks, signing_key, access_token
):
    with pytest.raises(OIDCError, match="access token malformed"):
        await _validate(
            db, provider, _sign(_claims(), signing_key), access_token=access_token
        )


@pytest.mark.asyncio
async def test_non_ascii_access_token_never_matches_at_hash(
    db, provider, serve_jwks, signing_key
):
    token = _sign(_claims(at_hash=_at_hash("ascii-token")), signing_key)
    with pytest.raises(OIDCError, match="at_hash mismatch"):
        await _validate(db, provider, token, access_token="t\u00f6ken")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "at_hash", ["\ud800", "caf\u00e9", "", None, [], {"a": 1}, 1.5, False]
)
async def test_malformed_at_hash_claim_is_rejected_not_raised(
    db, provider, serve_jwks, signing_key, at_hash
):
    claims = _claims()
    claims["at_hash"] = at_hash
    token = _sign_json_payload(claims, signing_key)
    with pytest.raises(OIDCError, match="at_hash mismatch"):
        await _validate(db, provider, token, access_token="access-token")


# --- verifier detail never reaches the error text ---

# Exceptions whose message embeds token-derived content.
SENTINEL_EXCEPTIONS = [
    jwt.ExpiredSignatureError(SENTINEL),
    jwt.ImmatureSignatureError(SENTINEL),
    jwt.InvalidIssuerError(SENTINEL),
    jwt.InvalidAudienceError(SENTINEL),
    jwt.MissingRequiredClaimError(SENTINEL),
    jwt.InvalidAlgorithmError(SENTINEL),
    jwt.InvalidSignatureError(SENTINEL),
    jwt.DecodeError(SENTINEL),
    jwt.InvalidKeyError(SENTINEL),
    jwt.InvalidTokenError(SENTINEL),
    OverflowError(SENTINEL),
    ValueError(SENTINEL),
    KeyError(SENTINEL),
    TypeError(SENTINEL),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("raised", SENTINEL_EXCEPTIONS, ids=lambda e: type(e).__name__)
async def test_decode_failure_text_is_a_fixed_category(
    db, provider, serve_jwks, signing_key, monkeypatch, raised
):
    def boom(*_args, **_kwargs):
        raise raised

    monkeypatch.setattr(oidc_service.jwt, "decode", boom)
    with pytest.raises(OIDCError) as caught:
        await _validate(db, provider, _sign(_claims(), signing_key))

    assert SENTINEL not in str(caught.value)
    assert str(caught.value).startswith("ID token validation failed: ")
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


@pytest.mark.asyncio
async def test_header_failure_text_is_a_fixed_category(
    db, provider, serve_jwks, signing_key, monkeypatch
):
    def boom(_token):
        raise jwt.DecodeError(SENTINEL)

    monkeypatch.setattr(oidc_service.jwt, "get_unverified_header", boom)
    with pytest.raises(OIDCError) as caught:
        await _validate(db, provider, _sign(_claims(), signing_key))

    assert str(caught.value) == "ID token validation failed: token malformed"


@pytest.mark.asyncio
async def test_key_import_failure_text_is_a_fixed_category(
    db, provider, serve_jwks, signing_key, monkeypatch
):
    def boom(_jwk):
        raise jwt.InvalidKeyError(SENTINEL)

    monkeypatch.setattr(oidc_service.RSAAlgorithm, "from_jwk", staticmethod(boom))
    with pytest.raises(OIDCError) as caught:
        await _validate(db, provider, _sign(_claims(), signing_key))

    assert str(caught.value) == "ID token validation failed: signing key invalid"


@pytest.mark.asyncio
async def test_real_verifier_failures_map_to_distinct_categories(
    db, provider, serve_jwks, signing_key
):
    cases = {
        "token expired": _claims(exp=int(time.time()) - 5),
        "issuer mismatch": _claims(iss=SENTINEL),
        "audience mismatch": _claims(aud=SENTINEL),
        "required claim missing": _claims(exp=None),
        "token not yet valid": _claims(nbf=int(time.time()) + 600),
    }
    for category, claims in cases.items():
        with pytest.raises(OIDCError) as caught:
            await _validate(db, provider, _sign(claims, signing_key))
        assert str(caught.value) == f"ID token validation failed: {category}"
        assert SENTINEL not in str(caught.value)


def test_runtime_does_not_import_python_jose():
    """The verifier is PyJWT; the retired library must not be what runs."""
    assert oidc_service.jwt is jwt
    assert not hasattr(oidc_service, "JWTError")
