from __future__ import annotations

import base64
import json
import unittest
from unittest.mock import Mock, patch

import server


class FakeResponse:
    def __init__(self, status_code: int, text: str, cookies=None):
        self.status_code = status_code
        self.text = text
        self.cookies = cookies or {}


class FakeSession:
    def __init__(self, responses, kwargs):
        self.responses = list(responses)
        self.kwargs = kwargs
        self.calls = []
        self.closed = False

    def get(self, url, timeout=None):
        self.calls.append((url, timeout))
        return self.responses.pop(0)

    def close(self):
        self.closed = True


class RateLimitCapMonsterTests(unittest.TestCase):
    def test_proxy_fields_and_payload_parser(self):
        fields = server._capmonster_proxy_fields("http://user%40x:p%3Ass@186.179.49.70:8000")
        self.assertEqual(fields, {
            "proxyType": "http",
            "proxyAddress": "186.179.49.70",
            "proxyPort": 8000,
            "proxyLogin": "user@x",
            "proxyPassword": "p:ss",
        })
        payload = {"remaining_pro": 10, "remaining_research": 2}
        self.assertEqual(server._parse_rate_limit_payload(json.dumps(payload)), payload)
        wrapped = "<html><pre>" + json.dumps(payload).replace('"', '&quot;') + "</pre></html>"
        self.assertEqual(server._parse_rate_limit_payload(wrapped), payload)
        with self.assertRaises(ValueError):
            server._parse_rate_limit_payload(json.dumps({"remaining_pro": "bad"}))

    def test_capmonster_cf_clearance_flow(self):
        quota = {"remaining_pro": 155, "remaining_research": 12}
        responses = [
            FakeResponse(403, "<html><title>Just a moment...</title></html>", cookies={"__cf_bm": "transport"}),
            FakeResponse(200, json.dumps(quota)),
        ]
        created_sessions = []

        def make_session(**kwargs):
            session = FakeSession([responses.pop(0)], kwargs)
            created_sessions.append(session)
            return session

        posts = Mock(side_effect=[
            {"errorId": 0, "taskId": 4242},
            {"errorId": 0, "status": "processing"},
            {"errorId": 0, "status": "ready", "cost": 0.0013, "solution": {"cf_clearance": "clearance-token"}},
        ])
        with patch.object(server, "CAPMONSTER_API_KEY", "test-key"), \
             patch.object(server, "CAPMONSTER_BASE_URL", "https://api.capmonster.cloud"), \
             patch.object(server, "PPLX_UPSTREAM_PROXY", "http://u:p@186.179.49.70:8000"), \
             patch.object(server, "CAPMONSTER_POLL_INTERVAL_S", 0.05), \
             patch.object(server, "CAPMONSTER_TIMEOUT_S", 10), \
             patch.object(server, "USER_AGENT", "Mozilla/5.0 Test"), \
             patch.object(server.time, "sleep", return_value=None), \
             patch.object(server.cffi_requests, "Session", side_effect=make_session), \
             patch.object(server, "_capmonster_post", posts):
            result, cost, detected = server._fetch_rate_limit_via_capmonster(
                {"__Secure-next-auth.session-token": "token"}
            )

        self.assertEqual(result, quota)
        self.assertAlmostEqual(cost, 0.0013)
        self.assertTrue(detected)
        self.assertEqual(len(created_sessions), 2)
        task = posts.call_args_list[0].args[1]["task"]
        self.assertEqual(task["type"], "TurnstileTask")
        self.assertEqual(task["cloudflareTaskType"], "cf_clearance")
        self.assertEqual(task["websiteKey"], "xxxxxx")
        self.assertEqual(task["userAgent"], "Mozilla/5.0 Test")
        self.assertEqual(task["proxyAddress"], "186.179.49.70")
        self.assertEqual(task["proxyPort"], 8000)
        self.assertEqual(task["proxyLogin"], "u")
        self.assertEqual(task["proxyPassword"], "p")
        self.assertEqual(base64.b64decode(task["htmlPageBase64"]).decode(), "<html><title>Just a moment...</title></html>")
        retry_cookies = created_sessions[1].kwargs["cookies"]
        self.assertEqual(retry_cookies["cf_clearance"], "clearance-token")
        self.assertEqual(retry_cookies["__cf_bm"], "transport")
        retry_headers = created_sessions[1].kwargs["headers"]
        self.assertEqual(retry_headers["accept"], "*/*")
        self.assertEqual(retry_headers["sec-fetch-mode"], "cors")
        self.assertEqual(retry_headers["referer"], "https://www.perplexity.ai/")
        self.assertNotIn("sec-fetch-site", retry_headers)

    def test_sync_falls_back_from_flaresolverr_to_capmonster_and_reports_stats(self):
        quota = {"remaining_pro": 42, "remaining_research": 7}
        state = {"remaining_pro": None, "remaining_research": None, "updated_at": 0, "last_error": None}
        with patch.object(server, "_rate_limit", state), \
             patch.object(server, "_rate_limit_generation", 0), \
             patch.object(server, "CAPMONSTER_API_KEY", "test-key"), \
             patch.object(server, "PPLX_RATE_LIMIT_METHODS", "flaresolverr,capmonster"), \
             patch.object(server, "load_cookies", return_value={"__Secure-next-auth.session-token": "token"}), \
             patch.object(server, "_fetch_rate_limit_via_flaresolverr", side_effect=RuntimeError("Connection refused")), \
             patch.object(server, "_fetch_rate_limit_via_capmonster", return_value=(quota, 0.0013, True)), \
             patch.object(server, "_report_captcha_event") as report:
            result = server._fetch_rate_limit_sync()

        self.assertEqual(result, quota)
        self.assertEqual(state["remaining_pro"], 42)
        self.assertEqual(state["remaining_research"], 7)
        self.assertEqual(state["last_method"], "capmonster")
        self.assertAlmostEqual(state["last_cost_usd"], 0.0013)
        report.assert_called_once_with(True, cost_usd=0.0013, method="capmonster")

    def test_sync_without_capmonster_key_records_clear_error(self):
        state = {"remaining_pro": None, "remaining_research": None, "updated_at": 0, "last_error": None}
        with patch.object(server, "_rate_limit", state), \
             patch.object(server, "_rate_limit_generation", 0), \
             patch.object(server, "CAPMONSTER_API_KEY", ""), \
             patch.object(server, "PPLX_RATE_LIMIT_METHODS", "capmonster"), \
             patch.object(server, "load_cookies", return_value={"__Secure-next-auth.session-token": "token"}):
            self.assertIsNone(server._fetch_rate_limit_sync())
        self.assertIn("CAPMONSTER_API_KEY", state["last_error"])

    def test_report_captcha_event_posts_to_farm(self):
        response = Mock(__enter__=Mock(return_value=Mock(read=Mock(return_value=b"{}"))),
                        __exit__=Mock(return_value=False))
        with patch.object(server, "FARM_CAPTCHA_STATS_URL", "https://farm.test/api/farm/captcha/events"), \
             patch.object(server, "FARM_API_KEY", "farm-key"), \
             patch.object(server, "PPLX_CAPTCHA_STATS_PROXY_ID", "qjus7pehtpikb42"), \
             patch("urllib.request.urlopen", return_value=response) as urlopen:
            server._report_captcha_event(True, cost_usd=0.0013, method="capmonster")
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://farm.test/api/farm/captcha/events")
        payload = json.loads(request.data.decode())
        self.assertEqual(payload["service"], "perplexity_pplx_proxy")
        self.assertEqual(payload["proxy_id"], "qjus7pehtpikb42")
        self.assertTrue(payload["solved"])
        self.assertAlmostEqual(payload["cost_usd"], 0.0013)
        self.assertEqual(request.get_header("X-farm-api-key"), "farm-key")


if __name__ == "__main__":
    unittest.main()
