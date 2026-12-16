"""
Robustness / information-disclosure checks. These don't test authorization
directly -- they test that malformed input gets a clean 4xx, never a 500
with a stack trace or internal class/package names in the body. A verbose
error handler is routinely how an attacker fingerprints the stack and
finds the next, more serious bug.

These all target /auth/v1/acl/set because it's a provider-only write
endpoint already exercised elsewhere in the suite. Note these tests don't
depend on knowing acl/set's exact field names the way the IDOR fixture in
conftest.py does: we're checking that a malformed REQUEST is rejected
cleanly (< 500, no leaked internals), which holds whether the server
rejects it for being malformed JSON/wrong types, or simply for not
matching the real schema -- either way it must not be a 500.
"""

from conftest import assert_no_internal_error_details

ACL_SET_ROUTE = "/auth/v1/acl/set"


class TestMalformedInputHandledCleanly:
    def test_malformed_json_body_rejected_cleanly(self, provider_client):
        resp = provider_client.post(
            ACL_SET_ROUTE,
            data="{this is not valid json",
            headers={"Content-Type": "application/json"},
        )
        assert 400 <= resp.status_code < 500
        assert_no_internal_error_details(resp)

    def test_wrong_content_type_rejected_cleanly(self, provider_client):
        resp = provider_client.post(
            ACL_SET_ROUTE,
            data='{"itemId": "x", "itemType": "RESOURCE_GROUP", "policy": "allow"}',
            headers={"Content-Type": "text/plain"},
        )
        assert resp.status_code < 500
        assert_no_internal_error_details(resp)

    def test_unexpected_field_types_rejected_cleanly(self, provider_client):
        # itemId as an object, itemType as a number, policy as null --
        # a type-confusion grab-bag that trips up naive deserializers.
        resp = provider_client.post(
            ACL_SET_ROUTE,
            json={"itemId": {"nested": "object"}, "itemType": 12345, "policy": None},
        )
        assert resp.status_code < 500
        assert_no_internal_error_details(resp)

    def test_oversized_field_handled_gracefully(self, provider_client):
        big_blob = "A" * (2 * 1024 * 1024)  # 2MB crammed into one field
        resp = provider_client.post(
            ACL_SET_ROUTE,
            json={"itemId": big_blob, "itemType": "RESOURCE_GROUP", "policy": "allow"},
        )
        assert resp.status_code < 500
        assert_no_internal_error_details(resp)

    def test_empty_body_rejected_cleanly(self, provider_client):
        resp = provider_client.post(
            ACL_SET_ROUTE, data="", headers={"Content-Type": "application/json"}
        )
        assert 400 <= resp.status_code < 500
        assert_no_internal_error_details(resp)
