import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient
from backend import relay_server


class TestRelayServer(unittest.TestCase):
    def setUp(self):
        relay_server.users.clear()
        relay_server.inboxes.clear()
        relay_server._rate_buckets.clear()
        self.client = TestClient(relay_server.app)

    def test_relay_stores_only_opaque_ciphertext_and_routing_ids(self):
        jwk = {"kty": "OKP", "crv": "X25519", "x": "abc123"}
        r = self.client.post("/api/register", json={"username": "bob", "public_key_jwk": jwk, "fingerprint": "AA:BB"})
        self.assertEqual(r.status_code, 200)

        pkt = {
            "sender": "alice",
            "recipient": "bob",
            "counter": 0,
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "OPAQUE_B64_CIPHERTEXT==",
        }
        s = self.client.post("/api/send", json=pkt)
        self.assertEqual(s.status_code, 200)
        inbox = self.client.get("/api/inbox/bob").json()["messages"]
        self.assertEqual(len(inbox), 1)
        stored = inbox[0]
        self.assertEqual(stored["sender"], "alice")
        self.assertEqual(stored["recipient"], "bob")
        self.assertEqual(stored["ciphertext"], "OPAQUE_B64_CIPHERTEXT==")
        self.assertNotIn("plaintext", stored)

    def test_strict_cors_rejects_disallowed_origin(self):
        res = self.client.get("/health", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(res.status_code, 200)
        self.assertNotIn("access-control-allow-origin", res.headers)

        ok = self.client.get("/health", headers={"Origin": relay_server.ALLOWED_ORIGINS[0]})
        self.assertEqual(ok.headers.get("access-control-allow-origin"), relay_server.ALLOWED_ORIGINS[0])

        ok_local = self.client.get("/health", headers={"Origin": "http://localhost:8000"})
        self.assertEqual(ok_local.headers.get("access-control-allow-origin"), "http://localhost:8000")

    def test_rate_limiting_returns_429(self):
        jwk = {"kty": "OKP", "crv": "X25519", "x": "abc123"}
        for i in range(relay_server.RATE_LIMIT_MAX):
            r = self.client.post("/api/register", json={"username": f"u{i}", "public_key_jwk": jwk, "fingerprint": "AA"})
            self.assertEqual(r.status_code, 200)
        r_over = self.client.post("/api/register", json={"username": "over", "public_key_jwk": jwk, "fingerprint": "AA"})
        self.assertEqual(r_over.status_code, 429)

    def test_rate_limiter_uses_last_trusted_x_forwarded_for(self):
        jwk = {"kty": "OKP", "crv": "X25519", "x": "abc123"}
        for i in range(relay_server.RATE_LIMIT_MAX):
            r = self.client.post(
                "/api/register",
                json={"username": f"xff{i}", "public_key_jwk": jwk, "fingerprint": "AA"},
                headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.9"},
            )
            self.assertEqual(r.status_code, 200)
        # Forged leading entry with same last entry (203.0.113.9) is still rate-limited
        r_over = self.client.post(
            "/api/register",
            json={"username": "xff_over", "public_key_jwk": jwk, "fingerprint": "AA"},
            headers={"X-Forwarded-For": "192.0.2.99, 203.0.113.9"},
        )
        self.assertEqual(r_over.status_code, 429)
        # Different last entry is counted separately
        r_other = self.client.post(
            "/api/register",
            json={"username": "xff_other", "public_key_jwk": jwk, "fingerprint": "AA"},
            headers={"X-Forwarded-For": "192.0.2.99, 198.51.100.7"},
        )
        self.assertEqual(r_other.status_code, 200)


if __name__ == "__main__":
    unittest.main()
