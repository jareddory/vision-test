"""Action routes accept only ALLOWED_IPS. /health stays open.

The client address is CF-Connecting-IP (then True-Client-IP) when the TCP
peer is Render's private proxy. A caller-supplied X-Forwarded-For is ignored.
All UISP HTTP traffic is mocked.
"""
import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["UISP_TOKEN"] = os.environ.get("UISP_TOKEN") or "test-token"
os.environ["WEBHOOK_SECRET"] = os.environ.get("WEBHOOK_SECRET") or "test-secret"

import uisp_service as mod

VISION_IP = "3.142.234.165"
OTHER_IP = "198.51.100.20"
# Render's proxy, as seen by the app. Private, so forwarding headers can apply.
RENDER_PROXY = ("10.21.157.68", 443)


class Resp:
    def __init__(self, status_code=200, text="ok"):
        self.status_code = status_code
        self.text = text

    def json(self):
        return {"ok": True}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def device():
    return {
        "identification": {
            "id": "dev-1",
            "mac": "AA:BB:CC:DD:EE:FF",
            "name": "Mike Roberts",
            "role": "station",
            "site": {
                "id": "site-1",
                "description": {"address": "123 North Main Street"},
            },
        },
        "ipAddress": "10.1.2.3",
        "overview": {"status": "active"},
    }


class IpAllowlistTests(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.get("ALLOWED_IPS")
        os.environ.pop("ALLOWED_IPS", None)
        mod._allowlist_warned_for = None

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("ALLOWED_IPS", None)
        else:
            os.environ["ALLOWED_IPS"] = self._saved
        mod._allowlist_warned_for = None

    def call(self, path, headers=None, query="", method="GET", body=b"", client=RENDER_PROXY):
        header_items = []
        for key, value in (headers or {}).items():
            header_items.append((key.lower().encode("latin-1"), value.encode("latin-1")))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query.encode("ascii"),
            "headers": header_items,
            "client": client,
            "server": ("vision-test.local", 443),
            "root_path": "",
        }
        sent = {"done": False, "status": None, "body": b""}

        async def receive():
            if sent["done"]:
                return {"type": "http.disconnect"}
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                sent["status"] = message["status"]
            elif message["type"] == "http.response.body":
                sent["body"] += message.get("body", b"")

        asyncio.run(mod.app(scope, receive, send))
        parsed = json.loads(sent["body"]) if sent["body"] else None
        return sent["status"], parsed

    def vision_headers(self, extra=None):
        headers = {"cf-connecting-ip": VISION_IP}
        if extra:
            headers.update(extra)
        return headers

    def secret_query(self, **extra):
        params = {"secret": mod.WEBHOOK_SECRET, "mac": "aa:bb:cc:dd:ee:ff", "ip": "10.1.2.3", "workflow_id": "WF-123"}
        params.update(extra)
        return urlencode(params)

    def reboot_patches(self, allow_uisp):
        calls = []

        def get_devices():
            calls.append("devices")
            if not allow_uisp:
                raise AssertionError("UISP was called")
            return [device()]

        def post(url, headers=None, timeout=None, json=None):
            calls.append(("POST", url))
            if not allow_uisp:
                raise AssertionError("UISP was called")
            return Resp(200)

        def unexpected(*args, **kwargs):
            raise AssertionError(f"unexpected UISP call: {args}")

        return calls, (
            patch.object(mod, "get_devices", get_devices),
            patch.object(mod.requests, "post", post),
            patch.object(mod.requests, "get", unexpected),
            patch.object(mod.requests, "put", unexpected),
            patch.object(mod.requests, "delete", unexpected),
        )

    def assert_forbidden(self, status, body):
        self.assertEqual(status, 403)
        self.assertEqual(body, {"result": "failed", "success": False, "message": "Forbidden"})

    def test_allowed_ip_passes_get_and_post(self):
        calls, patches = self.reboot_patches(allow_uisp=True)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers=self.vision_headers({"x-forwarded-for": OTHER_IP}),
                query=self.secret_query(),
            )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"], "success")
        self.assertIs(body["success"], True)
        self.assertEqual(body["message"], "Reboot command sent")
        self.assertEqual(body["workflow_id"], "WF-123")
        self.assertEqual(body["match_method"], "mac+ip")
        self.assertEqual(calls[0], "devices")
        self.assertTrue(any(kind == "POST" and path.endswith("/devices/dev-1/reboot") for kind, path in calls[1:]))

        calls, patches = self.reboot_patches(allow_uisp=True)
        payload = {"mac": "aa:bb:cc:dd:ee:ff", "ip": "10.1.2.3", "workflow_id": "WF-123"}
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                method="POST",
                headers=self.vision_headers({"content-type": "application/json"}),
                query=urlencode({"secret": mod.WEBHOOK_SECRET}),
                body=json.dumps(payload).encode(),
            )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"], "success")
        self.assertEqual(body["message"], "Reboot command sent")
        self.assertTrue(any(kind == "POST" for kind, _path in calls[1:]))

    def test_other_ip_is_403_before_any_uisp_call(self):
        calls, patches = self.reboot_patches(allow_uisp=False)
        query = "secret=not-the-real-secret&marker=QUERYLEAK&mac=aa:bb:cc:dd:ee:ff"
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            with self.assertLogs("uisp", level="WARNING") as captured:
                status, body = self.call(
                    "/reboot-cpe",
                    headers={"cf-connecting-ip": OTHER_IP, "x-forwarded-for": VISION_IP},
                    query=query,
                )
        self.assert_forbidden(status, body)
        self.assertEqual(calls, [])
        messages = [record.getMessage() for record in captured.records]
        self.assertTrue(any(f"client_ip={OTHER_IP}" in line and "path=/reboot-cpe" in line for line in messages))
        for line in messages:
            self.assertNotIn("QUERYLEAK", line)
            self.assertNotIn("secret", line.lower())
            self.assertNotIn("?", line)

        for path in ("/cancel-cpe", "/remove-cpe", "/rename-cpe", "/docs"):
            with self.subTest(path=path):
                calls, patches = self.reboot_patches(allow_uisp=False)
                with patches[0], patches[1], patches[2], patches[3], patches[4]:
                    status, body = self.call(path, headers={"cf-connecting-ip": OTHER_IP}, query=query)
                self.assert_forbidden(status, body)
                self.assertEqual(calls, [])

    def test_spoofed_forwarded_header_does_not_bypass(self):
        cases = {
            "xff only, private peer": {
                "headers": {"x-forwarded-for": VISION_IP},
                "client": RENDER_PROXY,
            },
            "xff lists the allowed ip first": {
                "headers": {"x-forwarded-for": f"{VISION_IP}, {OTHER_IP}"},
                "client": RENDER_PROXY,
            },
            "xff is allowed but cf-connecting-ip is not": {
                "headers": {"x-forwarded-for": VISION_IP, "cf-connecting-ip": OTHER_IP},
                "client": RENDER_PROXY,
            },
            "public peer supplies the allowed ip in both headers": {
                "headers": {"x-forwarded-for": VISION_IP, "cf-connecting-ip": VISION_IP},
                "client": (OTHER_IP, 443),
            },
            "loopback peer supplies the allowed ip via xff": {
                "headers": {"x-forwarded-for": VISION_IP},
                "client": ("127.0.0.1", 1234),
            },
            "duplicate cf-connecting-ip fails closed": {
                "headers": {"cf-connecting-ip": VISION_IP},
                "client": RENDER_PROXY,
                "duplicate": True,
            },
        }
        for name, case in cases.items():
            with self.subTest(name=name):
                headers = dict(case["headers"])
                calls, patches = self.reboot_patches(allow_uisp=False)
                with patches[0], patches[1], patches[2], patches[3], patches[4], \
                     self.assertLogs("uisp", level="WARNING") as captured:
                    if case.get("duplicate"):
                        status, body = self._call_duplicate_cf(case["client"])
                    else:
                        status, body = self.call(
                            "/reboot-cpe",
                            headers=headers,
                            query="marker=QUERYLEAK",
                            client=case["client"],
                        )
                self.assert_forbidden(status, body)
                self.assertEqual(calls, [])
                message = " ".join(record.getMessage() for record in captured.records)
                self.assertNotIn("QUERYLEAK", message)
                if name == "public peer supplies the allowed ip in both headers":
                    self.assertIn(f"client_ip={OTHER_IP}", message)
                    self.assertNotIn(f"client_ip={VISION_IP}", message)
                if name == "loopback peer supplies the allowed ip via xff":
                    self.assertIn("client_ip=127.0.0.1", message)
                    self.assertNotIn(f"client_ip={VISION_IP}", message)

    def _call_duplicate_cf(self, client):
        """Two CF-Connecting-IP headers. getlist must not take the allowed one."""
        scope_headers = [
            (b"cf-connecting-ip", VISION_IP.encode()),
            (b"cf-connecting-ip", OTHER_IP.encode()),
            (b"x-forwarded-for", VISION_IP.encode()),
        ]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": "/reboot-cpe",
            "raw_path": b"/reboot-cpe",
            "query_string": b"marker=QUERYLEAK",
            "headers": scope_headers,
            "client": client,
            "server": ("vision-test.local", 443),
            "root_path": "",
        }
        sent = {"done": False, "status": None, "body": b""}

        async def receive():
            if sent["done"]:
                return {"type": "http.disconnect"}
            sent["done"] = True
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                sent["status"] = message["status"]
            elif message["type"] == "http.response.body":
                sent["body"] += message.get("body", b"")

        asyncio.run(mod.app(scope, receive, send))
        parsed = json.loads(sent["body"]) if sent["body"] else None
        return sent["status"], parsed

    def test_default_applies_when_env_unset(self):
        self.assertEqual(mod.DEFAULT_ALLOWED_IPS, VISION_IP)
        for label, setup in (
            ("unset", lambda: os.environ.pop("ALLOWED_IPS", None)),
            ("blank", lambda: os.environ.__setitem__("ALLOWED_IPS", "   ")),
        ):
            with self.subTest(label=label):
                setup()
                calls, patches = self.reboot_patches(allow_uisp=True)
                with patches[0], patches[1], patches[2], patches[3], patches[4]:
                    status, body = self.call(
                        "/reboot-cpe",
                        headers=self.vision_headers(),
                        query=self.secret_query(),
                    )
                self.assertEqual(status, 200, body)
                self.assertEqual(body["message"], "Reboot command sent")

                calls, patches = self.reboot_patches(allow_uisp=False)
                with patches[0], patches[1], patches[2], patches[3], patches[4]:
                    status, body = self.call(
                        "/reboot-cpe",
                        headers={"cf-connecting-ip": OTHER_IP},
                        query="marker=QUERYLEAK",
                    )
                self.assert_forbidden(status, body)
                self.assertEqual(calls, [])

    def test_env_replaces_default_and_accepts_cidr(self):
        os.environ["ALLOWED_IPS"] = "203.0.113.0/24"
        calls, patches = self.reboot_patches(allow_uisp=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, _body = self.call("/reboot-cpe", headers=self.vision_headers(), query="marker=QUERYLEAK")
        self.assertEqual(status, 403)
        self.assertEqual(calls, [])

        calls, patches = self.reboot_patches(allow_uisp=True)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers={"cf-connecting-ip": "203.0.113.50"},
                query=self.secret_query(),
            )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"], "success")

        os.environ["ALLOWED_IPS"] = f"{VISION_IP}, 203.0.113.10/32, not-an-ip"
        calls, patches = self.reboot_patches(allow_uisp=True)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers={"cf-connecting-ip": "203.0.113.10"},
                query=self.secret_query(),
            )
        self.assertEqual(status, 200, body)

    def test_health_stays_open_and_has_no_data(self):
        calls, patches = self.reboot_patches(allow_uisp=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            with self.assertNoLogs("uisp", level="WARNING"):
                status, body = self.call(
                    "/health",
                    headers={"cf-connecting-ip": OTHER_IP, "x-forwarded-for": VISION_IP},
                    query="secret=not-the-real-secret&marker=QUERYLEAK",
                )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"result": "success", "status": "ok"})
        self.assertEqual(calls, [])

        # /health/ is not the health route. A redirect would keep the query string.
        calls, patches = self.reboot_patches(allow_uisp=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/health/",
                headers={"cf-connecting-ip": VISION_IP},
                query="marker=QUERYLEAK",
                client=(OTHER_IP, 443),
            )
        self.assert_forbidden(status, body)
        self.assertEqual(calls, [])

    def test_allowed_ip_still_rejects_a_bad_secret(self):
        calls, patches = self.reboot_patches(allow_uisp=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers=self.vision_headers(),
                query="secret=not-the-real-secret&mac=aa:bb:cc:dd:ee:ff&ip=10.1.2.3",
            )
        self.assertEqual(status, 401)
        self.assertEqual(body.get("detail"), "Invalid or missing webhook secret")
        self.assertEqual(calls, [])

    def test_ipv4_mapped_cloudflare_header_matches_default(self):
        calls, patches = self.reboot_patches(allow_uisp=True)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers={"cf-connecting-ip": "::ffff:3.142.234.165"},
                query=self.secret_query(),
            )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"], "success")

    def test_true_client_ip_used_only_when_cf_header_absent(self):
        calls, patches = self.reboot_patches(allow_uisp=True)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers={"true-client-ip": VISION_IP, "x-forwarded-for": OTHER_IP},
                query=self.secret_query(),
            )
        self.assertEqual(status, 200, body)

        calls, patches = self.reboot_patches(allow_uisp=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            status, body = self.call(
                "/reboot-cpe",
                headers={"cf-connecting-ip": "not-an-ip", "true-client-ip": VISION_IP},
                query="marker=QUERYLEAK",
            )
        self.assert_forbidden(status, body)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
