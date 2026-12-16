class TestFunctionLevelAuthorization:
    """Vertical privilege escalation: can a lower-privileged or unauthenticated
    caller reach a route that should require a higher role?"""

    def test_consumer_cannot_hit_admin_routes(self, consumer_client):
        resp = consumer_client.get("/auth/v1/admin/provider/registrations")
        assert resp.status_code in (401, 403)

    def test_provider_cannot_hit_admin_routes(self, provider_client):
        resp = provider_client.get("/auth/v1/admin/provider/registrations")
        assert resp.status_code in (401, 403)

    def test_provider_cannot_register_resource_servers(self, provider_client, new_rs_payload):
        resp = provider_client.post("/auth/v1/admin/resourceservers", json=new_rs_payload)
        assert resp.status_code in (401, 403)

    def test_consumer_cannot_register_resource_servers(self, consumer_client, new_rs_payload):
        resp = consumer_client.post("/auth/v1/admin/resourceservers", json=new_rs_payload)
        assert resp.status_code in (401, 403)

    def test_consumer_cannot_set_acl_policy(self, consumer_client):
        # acl/set is a provider-only action. A consumer calling it is a
        # role check bypass, distinct from the object-ownership IDOR check
        # in test_object_lvl_authz.py.
        resp = consumer_client.post(
            "/auth/v1/apd",
            json={"name": "Demo", "url": "demo.test.com", "owner": "consumer1@test.com"},
        )
        assert resp.status_code in (401, 403)

    def test_anonymous_cannot_hit_admin_routes(self, anonymous_client):
        resp = anonymous_client.get("/auth/v1/admin/provider/registrations")
        assert resp.status_code == 401

    def test_anonymous_cannot_register_resource_servers(self, anonymous_client, new_rs_payload):
        resp = anonymous_client.post("/auth/v1/admin/resourceservers", json=new_rs_payload)
        assert resp.status_code == 401
