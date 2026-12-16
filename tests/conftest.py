import json
import os
import time

import jwt
import pytest
import requests
from cryptography.hazmat.primitives import serialization
from dotenv import load_dotenv
from jwt.algorithms import RSAAlgorithm

load_dotenv()

AAA_BASE_URL = os.environ.get("AAA_BASE_URL")
KEYCLOAK_BASE_URL = os.environ.get("KEYCLOAK_BASE_URL")
KEYCLOAK_REALM = os.environ.get("KEYCLOAK_REALM")

# admin only route, used for testing privelege escalation
ADMIN_ROUTE = "/auth/v1/admin/provider/registrations"

# any valid route to test token validity
TEST_ROUTE = "/auth/v1/user/roles"

# for assert_no_internal_error_details()
_STACK_TRACE_MARKERS = (
    "Exception",
    "Caused by",
    "\tat ",
    " at java.",
    "StackTrace",
    "iudx.aaa.server",
    "io.vertx",
    "java.lang.",
)

# check that an error response doesn't leak implementation details
def assert_no_internal_error_details(resp):
    body = resp.text
    leaked = [m for m in _STACK_TRACE_MARKERS if m in body]
    assert not leaked, (
        f"response might leak internal details: {leaked} in "
        f"{body[:500]!r}"
    )

# obtain keycloak token
def _keycloak_token(username, password):
    resp = requests.post(
        f"{KEYCLOAK_BASE_URL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": os.environ["AAA_KEYCLOAK_CLIENT_ID"],
            "client_secret": os.environ["AAA_KEYCLOAK_CLIENT_SECRET"],
            "username": username,
            "password": password,
            "scope": "email openid", # OIDC requirement
        },
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


# base session
class _BaseClient:
    def __init__(self):
        self.session = requests.Session()

    def request(self, method, path, **kw):
        return self.session.request(method, f"{AAA_BASE_URL}{path}", **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)


# authz session
class RoleClient(_BaseClient):
    def __init__(self, role, kc_token):
        super().__init__()
        self.role = role
        self.token = kc_token
        self.session.headers.update({"Authorization": f"Bearer {kc_token}"})


def _role_client(role):
    kc_token = _keycloak_token(
        os.environ[f"{role.upper()}_TEST_USERNAME"],
        os.environ[f"{role.upper()}_TEST_PASSWORD"],
    )
    return RoleClient(role, kc_token)


# Role clients
@pytest.fixture(scope="session")
def admin_client():
    return _role_client("RS_ADMIN")


@pytest.fixture(scope="session")
def provider_client():
    return _role_client("PROVIDER")


@pytest.fixture(scope="session")
def consumer_client():
    return _role_client("CONSUMER")


@pytest.fixture(scope="session")
def provider2_client():
    return _role_client("provider", "PROVIDER2")


@pytest.fixture(scope="session")
def consumer2_client():
    return _role_client("consumer", "CONSUMER2")


@pytest.fixture
def anonymous_client():
    return _BaseClient()


@pytest.fixture(scope="session")
def aaa_base_url():
    return AAA_BASE_URL


# JWT forgery helpers
@pytest.fixture(scope="session")
def consumer_token():
    return _keycloak_token(
        os.environ["CONSUMER_TEST_USERNAME"], os.environ["CONSUMER_TEST_PASSWORD"]
    )


@pytest.fixture(scope="session")
# keycloak direct access grant 
def consumer_token_response():
    resp = requests.post(
        f"{KEYCLOAK_BASE_URL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": os.environ["AAA_KEYCLOAK_CLIENT_ID"],
            "client_secret": os.environ["AAA_KEYCLOAK_CLIENT_SECRET"],
            "username": os.environ["CONSUMER_TEST_USERNAME"],
            "password": os.environ["CONSUMER_TEST_PASSWORD"],
            "scope": "email openid",
        },
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()


@pytest.fixture
def consumer_id_token(consumer_token_response):
    token = consumer_token_response.get("id_token")
    if not token:
        pytest.skip("Keycloak didn't return an id_token -- check the 'openid' scope is granted to this client")
    return token


@pytest.fixture
def consumer_refresh_token(consumer_token_response):
    token = consumer_token_response.get("refresh_token")
    if not token:
        pytest.skip("Keycloak didn't return a refresh_token for this client/grant")
    return token


@pytest.fixture(scope="session")
# decoding a genuine token without sig verification to forge tokens
def valid_token_payload(consumer_token):
    return jwt.decode(consumer_token, options={"verify_signature": False})


@pytest.fixture(scope="session")
def keycloak_signing_public_key():
    resp = requests.get(
        f"{KEYCLOAK_BASE_URL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/certs",
        timeout=10,
    )
    resp.raise_for_status()
    jwks = resp.json()["keys"]
    jwk = next(
        (k for k in jwks if k.get("use") == "sig" and k.get("kty") == "RSA"),
        jwks[0],
    )
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture
def new_rs_payload():
    return {
        "name": "PyTest Demo",
        "url": "pytest.demo.com",
        "owner": "random@test.com",
    }