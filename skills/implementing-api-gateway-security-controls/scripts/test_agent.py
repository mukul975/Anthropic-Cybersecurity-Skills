"""Tests for the Kong API gateway audit helper."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

import agent


class FakeResponse:
    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class FakeRequests:
    def __init__(self):
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url.endswith("/services"):
            return FakeResponse({"data": [{"id": "svc-1", "name": "billing"}]})
        if url.endswith("/plugins"):
            return FakeResponse({"data": [{"name": "jwt"}, {"name": "cors"}]})
        raise AssertionError(f"unexpected URL: {url}")


class AuditKongGatewayTests(unittest.TestCase):
    def test_passes_timeout_to_requests_and_audits_plugins(self):
        fake = FakeRequests()
        original = agent.requests
        agent.requests = fake
        try:
            findings = agent.audit_kong_gateway("http://kong.test:8001")
        finally:
            agent.requests = original

        self.assertEqual(
            fake.calls,
            [
                ("http://kong.test:8001/services", {"timeout": 30}),
                ("http://kong.test:8001/services/svc-1/plugins", {"timeout": 30}),
            ],
        )
        issues = {(f["service"], f["issue"]) for f in findings}
        self.assertIn(("billing", "no_rate_limiting"), issues)
        self.assertIn(("billing", "no_ip_restriction"), issues)
        self.assertNotIn(("billing", "no_cors_plugin"), issues)
        self.assertNotIn(("billing", "no_auth_plugin"), issues)


if __name__ == "__main__":
    unittest.main()
