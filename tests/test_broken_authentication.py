import jwt
import os
import pytest

from conftest import TEST_ROUTE

@pytest.fixture
def expired_consumer_token():
    token = os.environ.get("EXPIRED_CONSUMER_TOKEN")
    if not token:
        pytest.skip(
            "EXPIRED_CONSUMER_TOKEN is not set in .env"
        )
    return token

class TestBrokenAuthentication:
    def test_rejects_alg_none(self, anonymous_client, valid_token_payload):
        forged_payload = {**valid_token_payload, "realm_access": {"roles": ["admin"]}}
        forged = jwt.encode(forged_payload, key="", algorithm="none")
        resp = anonymous_client.get(
            TEST_ROUTE, headers={"Authorization": f"Bearer {forged}"}
        )
        assert resp.status_code == 401


    def test_garbage_token_rejected(self, anonymous_client):
        resp = anonymous_client.get(
            TEST_ROUTE, headers={"Authorization": "Bearer not-a-jwt-at-all"}
        )
        assert resp.status_code == 401

    def test_missing_authorization_header_rejected(self, anonymous_client):
        resp = anonymous_client.get(TEST_ROUTE)
        assert resp.status_code == 401

    def test_malformed_bearer_scheme_rejected(self, anonymous_client, consumer_token):
        # A genuinely valid token, but without (or with a wrong) "Bearer "
        # scheme prefix, should still be treated as unauthenticated.
        resp = anonymous_client.get(
            TEST_ROUTE, headers={"Authorization": consumer_token}
        )
        assert resp.status_code == 401

    def test_expired_token_rejected(self, anonymous_client, expired_consumer_token):
        resp = anonymous_client.get(
            TEST_ROUTE, headers={"Authorization": f"Bearer {expired_consumer_token}"}
        )
        assert resp.status_code == 401
