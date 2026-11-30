"""/reboot-cpe: unique MAC, then IP, strict name, or UISP site address.

A stale or missing IP must not block the reboot. A weak name, a wrong house
number, or no confirming field must not POST /devices/{id}/reboot.
All UISP HTTP traffic is mocked.
"""
import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["UISP_TOKEN"] = os.environ.get("UISP_TOKEN") or "test-token"
os.environ["WEBHOOK_SECRET"] = os.environ.get("WEBHOOK_SECRET") or "test-secret"

import uisp_service as mod
from fastapi import HTTPException


class FakeRequest:
    def __init__(self, method="GET", params=None, body=None):
        self.method = method
        self.query_params = params or {}
        self._body = {} if body is None else body

    async def json(self):
        return self._body


class Resp:
    def __init__(self, status_code=200, body=None, text=""):
        self.status_code = status_code
        self._body = body
        self.text = text or (json.dumps(body) if body is not None else "")

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def cpe(
    status="active",
    role="station",
    mac="AA:BB:CC:DD:EE:FF",
    ip="10.1.2.3",
    name="Mike Roberts",
    did="dev-1",
    site_id="site-1",
    site_address=None,
    status_key="overview",
):
    site = {"id": site_id} if site_id is not None else None
    if site is not None and site_address is not None:
        site["description"] = {"address": site_address}
    device = {
        "identification": {
            "id": did,
            "mac": mac,
            "name": name,
            "role": role,
            "site": site,
        },
        "ipAddress": ip,
    }
    if status_key == "overview":
        device["overview"] = {"status": status}
    elif status_key == "top":
        device["status"] = status
    return device


def site_payload(address="123 North Main Street", **description_extra):
    description = {
        "address": address,
        "note": "999 Other Road — not an address",
        "contact": {"name": "Someone Else"},
        "location": {"longitude": -89.4, "latitude": 43.0},
        "ipAddresses": ["10.9.9.9"],
    }
    description.update(description_extra)
    return {
        "id": "site-1",
        "identification": {"id": "site-1", "name": "Mike Roberts", "type": "endpoint"},
        "description": description,
    }


class Uisp:
    def __init__(self, devices, site=None, site_status=200, reboot_status=200, reboot_text="ok"):
        self.devices = devices
        self.site = {} if site is None else site
        self.site_status = site_status
        self.reboot_status = reboot_status
        self.reboot_text = reboot_text
        self.calls = []

    def get_devices(self):
        self.calls.append(("GET", "/devices"))
        return self.devices

    def get(self, url, headers=None, timeout=None, params=None):
        path = url.replace(mod.UISP_BASE, "")
        self.calls.append(("GET", path))
        if not path.startswith("/sites/"):
            raise AssertionError(f"unexpected GET {path}")
        if self.site_status != 200:
            return Resp(self.site_status, text="site down")
        return Resp(200, self.site)

    def post(self, url, headers=None, timeout=None, json=None):
        path = url.replace(mod.UISP_BASE, "")
        self.calls.append(("POST", path))
        return Resp(self.reboot_status, text=self.reboot_text)

    def forbid_write(self, *args, **kwargs):
        raise AssertionError(f"reboot-cpe must not write: {args}")

    def posts(self):
        return [path for kind, path in self.calls if kind == "POST"]

    def site_gets(self):
        return [path for kind, path in self.calls if kind == "GET" and path.startswith("/sites/")]


class RebootCpeTests(unittest.TestCase):
    def invoke(self, request, uisp, secret=None):
        secret = mod.WEBHOOK_SECRET if secret is None else secret
        with patch.object(mod, "get_devices", uisp.get_devices), \
             patch.object(mod.requests, "get", uisp.get), \
             patch.object(mod.requests, "post", uisp.post), \
             patch.object(mod.requests, "put", uisp.forbid_write), \
             patch.object(mod.requests, "delete", uisp.forbid_write):
            resp = asyncio.run(mod.reboot_cpe(request, secret))
        return resp, json.loads(resp.body)

    def params(self, **extra):
        data = {
            "mac": "aa-bb-cc-dd-ee-ff",
            "ip": "10.1.2.3",
            "workflow_id": "WF-123",
        }
        data.update(extra)
        return data

    def assert_rebooted(self, body, uisp, method, name="Mike Roberts"):
        self.assertEqual(body["result"], "success")
        self.assertIs(body["success"], True)
        self.assertEqual(body["message"], "Reboot command sent")
        self.assertEqual(body["workflow_id"], "WF-123")
        self.assertEqual(body["device_id"], "dev-1")
        self.assertEqual(body["mac"], "AABBCCDDEEFF")
        self.assertEqual(body["name"], name)
        self.assertEqual(body["match_method"], method)
        self.assertEqual(body["status"], "active")
        self.assertNotIn("would_reboot", body)
        self.assertEqual(uisp.posts(), ["/devices/dev-1/reboot"])

    def assert_not_rebooted(self, uisp):
        self.assertEqual(uisp.posts(), [])

    # --- name and address rules ----------------------------------------
    def test_name_rules_exact_reversed_and_weak(self):
        self.assertTrue(mod.reboot_names_match("Mike Roberts", "Mike Roberts"))
        self.assertTrue(mod.reboot_names_match("MIKE ROBERTS", "Mike Roberts"))
        self.assertTrue(mod.reboot_names_match("Roberts Mike", "Mike Roberts"))
        self.assertTrue(mod.reboot_names_match("Roberts, Mike", "Mike Roberts"))
        self.assertFalse(mod.reboot_names_match("Mike", "Mike Roberts"))
        # Cancel's 4-character window would accept this. Reboot must not.
        self.assertFalse(mod.reboot_names_match("sohncindy", "Cindy Sohn"))
        self.assertTrue(mod.reboot_names_match("Sohn Cindy", "Cindy Sohn"))

    def test_address_rules_abbreviations_house_and_locality(self):
        self.assertTrue(mod.addresses_match("123 N. Main St.", "123 North Main Street"))
        self.assertTrue(mod.addresses_match(
            "123 N. Main St.",
            "123 North Main Street, Springfield, WI 62701",
        ))
        self.assertTrue(mod.addresses_match(
            "123 N Main St, Springfield, WI",
            "123 North Main Street, Springfield, WI",
        ))
        self.assertFalse(mod.addresses_match("456 N. Main St.", "123 North Main Street"))
        self.assertFalse(mod.addresses_match("123 Oak Ave", "123 Main Street"))
        self.assertFalse(mod.addresses_match("123 Main St", "123 Main Avenue"))
        self.assertFalse(mod.addresses_match(
            "123 N Main St, Springfield",
            "123 North Main Street, Shelbyville",
        ))
        self.assertFalse(mod.addresses_match("123 Main St Apt 4", "123 Main Street Apt 9"))
        self.assertFalse(mod.addresses_match("123 County Road 12", "123 County Rd 99"))
        self.assertFalse(mod.addresses_match("123 N St", "123 North Street"))
        self.assertFalse(mod.addresses_match("Main Street", "123 Main Street"))

    def test_fetched_site_prefers_description_address(self):
        payload = site_payload("123 North Main Street")
        payload["address"] = "999 Wrong Road"
        payload["description"]["streetAddress"] = "999 Wrong Road"
        self.assertEqual(mod.address_from_fetched_site(payload), "123 North Main Street")

    def test_fetched_site_falls_back_when_description_address_blank(self):
        payload = site_payload("")
        payload["description"]["location"]["address"] = "123 North Main Street"
        self.assertEqual(mod.address_from_fetched_site(payload), "123 North Main Street")
        payload["description"]["location"].pop("address")
        payload["description"]["streetAddress"] = "45 Oak Avenue"
        self.assertEqual(mod.address_from_fetched_site(payload), "45 Oak Avenue")

    def test_note_and_coordinates_are_not_addresses(self):
        payload = site_payload("")
        self.assertEqual(mod.address_from_fetched_site(payload), "")
        self.assertEqual(mod.address_from_site_obj({"id": "site-1", "name": "Mike Roberts"}), "")

    # --- HTTP -----------------------------------------------------------
    def test_ip_match_reboots_and_reads_description_address(self):
        uisp = Uisp([cpe()], site=site_payload())
        with patch.object(mod, "log_req") as log_req:
            resp, body = self.invoke(FakeRequest(params=self.params(name="nope", address="nope")), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+ip")
        self.assertEqual(body["ip"], "10.1.2.3")
        self.assertEqual(body["site_address"], "123 North Main Street")
        self.assertEqual(uisp.site_gets(), ["/sites/site-1"])
        detail = log_req.call_args.args[-1]
        self.assertIn("match_method=mac+ip", detail)
        self.assertIn("device_id=dev-1", detail)

    def test_post_json_uses_the_same_path(self):
        uisp = Uisp([cpe()], site=site_payload())
        resp, body = self.invoke(FakeRequest(method="POST", body=self.params()), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+ip")

    def test_name_exact_when_ip_was_released(self):
        device = cpe(site_address="123 North Main Street")
        uisp = Uisp([device])
        params = self.params(ip="", name="Mike Roberts")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+name")
        self.assertEqual(body["site_address"], "123 North Main Street")
        self.assertEqual(uisp.site_gets(), [])

    def test_name_reversed_matches_when_ip_does_not(self):
        uisp = Uisp([cpe()], site=site_payload())
        params = self.params(ip="10.9.9.9", name="Roberts Mike")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+name")

    def test_weak_name_is_rejected_and_does_not_reboot(self):
        uisp = Uisp([cpe()], site=site_payload())
        params = self.params(ip="10.9.9.9", name="Mike")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertEqual(body["result"], "failed")
        self.assertIs(body["success"], False)
        self.assertEqual(body["message"], "MAC matched but IP, name, and address did not match")
        self.assertEqual(body["workflow_id"], "WF-123")
        self.assert_not_rebooted(uisp)
        self.assertEqual(uisp.site_gets(), [])

    def test_cancel_style_substring_name_is_rejected(self):
        device = cpe(name="Cindy Sohn")
        uisp = Uisp([device], site=site_payload("123 North Main Street"))
        params = self.params(ip="", name="sohncindy")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertIn("did not match", body["message"])
        self.assert_not_rebooted(uisp)

    def test_address_abbreviations_match_via_site_get(self):
        uisp = Uisp([cpe(name="Radio Hostname")], site=site_payload("123 North Main Street"))
        params = self.params(ip="10.9.9.9", name="Mike", address="123 N. Main St.")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+address", name="Radio Hostname")
        self.assertEqual(body["site_address"], "123 North Main Street")
        self.assertEqual(uisp.site_gets(), ["/sites/site-1"])

    def test_address_house_number_mismatch_does_not_reboot(self):
        uisp = Uisp([cpe()], site=site_payload("123 North Main Street"))
        params = self.params(ip="10.9.9.9", name="Mike", address="456 N Main St")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertEqual(body["message"], "MAC matched but IP, name, and address did not match")
        self.assert_not_rebooted(uisp)
        self.assertEqual(uisp.site_gets(), ["/sites/site-1"])

    def test_address_fallback_field_used_when_description_address_blank(self):
        payload = site_payload("")
        payload["description"]["location"]["address"] = "123 North Main Street"
        uisp = Uisp([cpe()], site=payload)
        params = self.params(ip="", name="", address="123 N. Main St.")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+address")
        self.assertEqual(body["site_address"], "123 North Main Street")

    def test_site_note_alone_does_not_match(self):
        uisp = Uisp([cpe()], site=site_payload(""))
        params = self.params(ip="", name="", address="999 Other Road")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assert_not_rebooted(uisp)

    def test_none_matched_is_409_and_reboot_is_not_called(self):
        uisp = Uisp([cpe()], site=site_payload("123 North Main Street"))
        params = self.params(ip="10.9.9.9", name="Someone Else", address="999 Oak Ave")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertEqual(body["result"], "failed")
        self.assertEqual(body["message"], "MAC matched but IP, name, and address did not match")
        self.assert_not_rebooted(uisp)

    def test_site_lookup_failure_does_not_reboot_or_500(self):
        uisp = Uisp([cpe()], site_status=500)
        params = self.params(ip="", name="Mike", address="123 N Main St")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assert_not_rebooted(uisp)

    def test_dry_run_does_not_call_reboot(self):
        uisp = Uisp([cpe()], site=site_payload())
        for flag in ("1", "true", "yes", "TRUE"):
            with self.subTest(dry_run=flag):
                uisp.calls = []
                params = self.params(dry_run=flag, name="Roberts, Mike")
                resp, body = self.invoke(FakeRequest(params=params), uisp)
                self.assertEqual(resp.status_code, 200, body)
                self.assertEqual(body["result"], "success")
                self.assertIs(body["would_reboot"], True)
                self.assertEqual(body["message"], "Dry run — reboot not sent")
                self.assertEqual(body["device_id"], "dev-1")
                self.assertEqual(body["name"], "Mike Roberts")
                self.assertEqual(body["site_address"], "123 North Main Street")
                self.assertEqual(body["match_method"], "mac+ip")
                self.assertEqual(body["status"], "active")
                self.assert_not_rebooted(uisp)

    def test_dry_run_false_still_reboots(self):
        uisp = Uisp([cpe()], site=site_payload())
        resp, body = self.invoke(FakeRequest(params=self.params(dry_run="false")), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+ip")

    def test_dry_run_post_json_boolean(self):
        uisp = Uisp([cpe()], site=site_payload())
        resp, body = self.invoke(
            FakeRequest(method="POST", body=self.params(dry_run=True)),
            uisp,
        )
        self.assertEqual(resp.status_code, 200, body)
        self.assertIs(body["would_reboot"], True)
        self.assert_not_rebooted(uisp)

    def test_offline_device_is_not_rebooted_even_on_dry_run(self):
        uisp = Uisp([cpe(status="disconnected")], site=site_payload())
        resp, body = self.invoke(FakeRequest(params=self.params(dry_run="yes")), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertIn("offline", body["message"].lower())
        self.assertNotIn("would_reboot", body)
        self.assert_not_rebooted(uisp)

    def test_infra_refused(self):
        uisp = Uisp([cpe(role="ap")], site=site_payload())
        resp, body = self.invoke(
            FakeRequest(params=self.params(name="Mike Roberts", address="123 N Main St")),
            uisp,
        )
        self.assertEqual(resp.status_code, 403, body)
        self.assertIn("Potential infrastructure device", body["message"])
        self.assert_not_rebooted(uisp)
        self.assertEqual(uisp.site_gets(), [])
        self.assertEqual([kind for kind, _ in uisp.calls], ["GET"])

    def test_duplicate_mac_refused(self):
        devices = [cpe(), cpe(did="dev-2", ip="10.4.5.6", name="Other Person")]
        uisp = Uisp(devices, site=site_payload())
        resp, body = self.invoke(FakeRequest(params=self.params()), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertIn("found 2", body["message"])
        self.assert_not_rebooted(uisp)
        self.assertEqual(uisp.site_gets(), [])

    def test_missing_mac_is_409(self):
        uisp = Uisp([], site=site_payload())
        resp, body = self.invoke(FakeRequest(params=self.params()), uisp)
        self.assertEqual(resp.status_code, 409, body)
        self.assertIn("found 0", body["message"])
        self.assert_not_rebooted(uisp)

    def test_invalid_mac_fails_before_lookup(self):
        uisp = Uisp([cpe()])
        resp, body = self.invoke(FakeRequest(params=self.params(mac="not-a-mac")), uisp)
        self.assertEqual(resp.status_code, 400, body)
        self.assertEqual(body["message"], "Invalid or missing MAC")
        self.assertEqual(uisp.calls, [])

    def test_missing_secret_is_rejected_before_any_uisp_call(self):
        uisp = Uisp([cpe()])
        with self.assertRaises(HTTPException) as caught:
            self.invoke(FakeRequest(params=self.params()), uisp, secret="")
        self.assertEqual(caught.exception.status_code, 401)
        self.assertEqual(uisp.calls, [])

    def test_reboot_command_failure_is_returned(self):
        uisp = Uisp([cpe()], site=site_payload(), reboot_status=500, reboot_text="nope")
        resp, body = self.invoke(FakeRequest(params=self.params()), uisp)
        self.assertEqual(resp.status_code, 500, body)
        self.assertEqual(body["result"], "failed")
        self.assertIn("Reboot command failed", body["message"])
        self.assertIn("nope", body["message"])
        self.assertEqual(uisp.posts(), ["/devices/dev-1/reboot"])

    def test_embedded_top_level_site_address_is_used(self):
        device = cpe()
        device["site"] = {"description": {"address": "123 North Main Street"}}
        uisp = Uisp([device])
        params = self.params(ip="", name="", address="123 N Main St")
        resp, body = self.invoke(FakeRequest(params=params), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+address")
        self.assertEqual(uisp.site_gets(), [])

    def test_ip_match_still_reboots_when_site_lookup_fails(self):
        uisp = Uisp([cpe()], site_status=503)
        resp, body = self.invoke(FakeRequest(params=self.params()), uisp)
        self.assertEqual(resp.status_code, 200, body)
        self.assert_rebooted(body, uisp, "mac+ip")
        self.assertIsNone(body["site_address"])


if __name__ == "__main__":
    unittest.main()
