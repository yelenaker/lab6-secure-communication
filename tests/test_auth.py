import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from server.app import auth
from server.app.main import app

ISSUER = auth.KEYCLOAK_ISSUER
PROTECTED = [
    ("POST", "/api/crypto-keys/generate/rsa-keys"),
    ("GET", "/api/crypto-keys/rsa-public-key/1"),
    ("POST", "/api/secure/session"),
    ("POST", "/api/secure/message"),
    ("GET", "/api/secure/sessions"),
    ("GET", "/api/sessions"),
]

realm_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeSigningKey:
    key = realm_key.public_key()


@pytest.fixture()
def client(monkeypatch):
    saved = dict(app.dependency_overrides)
    app.dependency_overrides.clear()
    monkeypatch.setattr(auth.jwks_client, "get_signing_key_from_jwt", lambda token: FakeSigningKey())
    yield TestClient(app)
    app.dependency_overrides.update(saved)


def make_token(key=realm_key, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": ["lab-api", "account"],
        "azp": "lab-spa",
        "sub": "user-1",
        "typ": "Bearer",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})


@pytest.mark.parametrize("method,path", PROTECTED)
def test_routes_require_token(client, method, path):
    r = client.request(method, path)
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jwt",
        make_token(key=foreign_key),
        make_token(aud="lab-spa", typ="ID"),
        make_token(typ="ID"),
        make_token(iss="http://evil.example/realms/oidc-lab"),
        make_token(exp=int(time.time()) - 10),
    ],
    ids=["garbage", "wrong-signature", "id-token", "typ-id", "wrong-issuer", "expired"],
)
def test_invalid_tokens_rejected(client, token):
    r = client.get("/api/sessions", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_valid_access_token_allowed(client):
    r = client.get("/api/sessions", headers={"Authorization": f"Bearer {make_token()}"})
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_health_is_public(client):
    assert client.get("/health").status_code == 200


def test_cors_preflight_before_auth(client):
    r = client.options(
        "/api/sessions",
        headers={
            "Origin": "http://localhost:4200",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,x-session-id,x-hash",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "http://localhost:4200"
