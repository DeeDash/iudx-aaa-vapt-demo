import pytest

from conftest import ADMIN_ROUTE

PATH_VARIANTS = [
    ADMIN_ROUTE + "/",                                  
    ADMIN_ROUTE.replace("/auth/v1/", "/auth/v1//"),      
    ADMIN_ROUTE.upper(),                                 
    "/auth/v1/admin/../admin/users",                     
    "/auth/v1/admin/%2e%2e/admin/users",                 
]


class TestPathNormalizationDoesNotBypassAuthz:
    @pytest.mark.parametrize("path", PATH_VARIANTS)
    def test_consumer_still_blocked_on_variant_path(self, consumer_client, path):
        resp = consumer_client.get(path)
        assert resp.status_code != 200

    @pytest.mark.parametrize("path", PATH_VARIANTS)
    def test_anonymous_still_blocked_on_variant_path(self, anonymous_client, path):
        resp = anonymous_client.get(path)
        assert resp.status_code != 200


class TestMethodTamperingDoesNotBypassAuthz:
    @pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
    def test_consumer_blocked_regardless_of_method(self, consumer_client, method):
        resp = consumer_client.request(method, ADMIN_ROUTE)
        assert resp.status_code not in (200, 201, 204)

    @pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
    def test_anonymous_blocked_regardless_of_method(self, anonymous_client, method):
        resp = anonymous_client.request(method, ADMIN_ROUTE)
        assert resp.status_code not in (200, 201, 204)


class TestMethodOverrideHeaderDoesNotBypassAuthz:
    OVERRIDE_HEADERS = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"]

    @pytest.mark.parametrize("header_name", OVERRIDE_HEADERS)
    def test_consumer_cannot_use_override_header_to_bypass_authz(self, consumer_client, header_name):
        resp = consumer_client.get(ADMIN_ROUTE, headers={header_name: "DELETE"})
        assert resp.status_code in (401, 403, 404)
