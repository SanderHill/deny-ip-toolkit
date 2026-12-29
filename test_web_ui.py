import hashlib
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import web_ui


def multipart(files, options):
    boundary = "deny-ip-test-boundary"
    parts = []
    for filename, contents in files:
        parts.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{filename}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n"
            ).encode()
            + contents
            + b"\r\n"
        )
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="options"\r\n\r\n'.encode()
        + json.dumps(options).encode()
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class WebUITests(unittest.TestCase):
    def setUp(self):
        self.server = web_ui.WebServer(0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.token = self.get_json("/api/state")["csrf_token"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, path, body=None, content_type=None, origin=None, csrf=None):
        headers = {}
        if body is not None:
            headers["Origin"] = origin if origin is not None else self.origin
            headers["X-CSRF-Token"] = csrf if csrf is not None else self.token
            headers["Content-Type"] = content_type or "application/json"
        request = urllib.request.Request(
            self.origin + path,
            data=body,
            headers=headers,
            method="POST" if body is not None else "GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read(), error.headers

    def get_json(self, path):
        return json.loads(self.request(path)[1])

    def post_json(self, path, options, **kwargs):
        status, body, _ = self.request(path, json.dumps(options).encode(), **kwargs)
        return status, json.loads(body)

    def analyze(self, files, options=None):
        options = options or {"permission_confirmed": True, "urls": []}
        body, content_type = multipart(files, options)
        status, result, _ = self.request("/api/analyze", body, content_type)
        return status, json.loads(result)

    def wait_for(self, phases):
        end = time.monotonic() + 8
        while time.monotonic() < end:
            state = self.get_json("/api/state")
            if state["phase"] in phases:
                return state
            time.sleep(0.02)
        self.fail(f"job did not reach {phases}")

    def test_complete_upload_analyze_deduplicate_and_download(self):
        filename = "..\\..\\<img src=x onerror=alert(1)>.txt"
        status, _ = self.analyze(
            [(filename, b"192.0.2.0/24\n192.0.2.1\n192.0.2.1\n2001:db8::1\n")],
            {
                "permission_confirmed": True,
                "urls": [],
                "upload_license": "private test",
            },
        )
        self.assertEqual(status, 202)
        state = self.wait_for({"analyzed", "failed"})
        self.assertEqual(state["phase"], "analyzed", state["error"])
        report = state["analysis"]
        self.assertEqual(report["counts"]["exact_duplicates"], 1)
        self.assertEqual(report["counts"]["covered_ips"], 1)
        self.assertEqual(report["exact_duplicates"][0]["entry"], "192.0.2.1")
        self.assertEqual(report["covered_ips"][0]["covering_range"], "192.0.2.0/24")
        self.assertNotIn("deny-ip-web-", json.dumps(report))
        self.assertEqual(report["sources"][0]["license"], "private test")
        self.assertEqual(
            report["sources"][0]["location"], "<img src=x onerror=alert(1)>.txt"
        )

        status, error = self.post_json(
            "/api/process", {"mode": "remove_ranges", "output_format": "text"}
        )
        self.assertEqual(status, 400)
        self.assertIn("confirm", error["error"])
        status, _ = self.post_json(
            "/api/process",
            {
                "mode": "remove_ranges",
                "output_format": "text",
                "acknowledge_range_loss": True,
            },
        )
        self.assertEqual(status, 202)
        state = self.wait_for({"ready", "failed"})
        self.assertEqual(state["phase"], "ready", state["error"])
        self.assertEqual(state["result"]["counts"]["removed_entries"], 1)
        self.assertTrue(state["result"]["warnings"])
        self.assertEqual(
            self.request("/api/download/output")[1],
            b"192.0.2.1\n2001:db8::1\n",
        )
        saved_report = json.loads(self.request("/api/download/report")[1])
        self.assertEqual(saved_report["settings"]["overlap_action"], "remove_ranges")
        self.assertEqual(saved_report["output"]["path"], "denylist.txt")
        self.assertFalse((self.server.job.root / "sources").exists())

    def test_find_and_json_export_are_distinct_from_report(self):
        self.analyze([("list.txt", b"192.0.2.1\n")])
        self.assertEqual(self.wait_for({"analyzed"})["phase"], "analyzed")
        self.assertEqual(
            self.post_json("/api/process", {"mode": "find", "output_format": "json"})[
                0
            ],
            202,
        )
        self.assertEqual(self.wait_for({"ready"})["phase"], "ready")
        output = json.loads(self.request("/api/download/output")[1])
        report = json.loads(self.request("/api/download/report")[1])
        self.assertEqual(output["kind"], "denylist")
        self.assertEqual(output["entries"], ["192.0.2.1"])
        self.assertEqual(report["status"], "success")
        self.assertEqual(report["output"]["format"], "json")

    def test_rejects_bad_origin_token_and_host(self):
        body, content_type = multipart(
            [("x.txt", b"192.0.2.1\n")], {"permission_confirmed": True, "urls": []}
        )
        self.assertEqual(
            self.request("/api/analyze", body, content_type, origin="http://evil.test")[
                0
            ],
            403,
        )
        self.assertEqual(
            self.request("/api/analyze", body, content_type, csrf="wrong")[0], 403
        )
        request = urllib.request.Request(
            self.origin + "/api/state", headers={"Host": "evil.test"}
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 403)
        caught.exception.close()

    def test_static_page_is_local_and_no_store(self):
        status, page, headers = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Find overlap. Choose what stays.", page)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertIn(b"textContent", self.request("/app.js")[1])

    def test_rejects_unpermitted_and_local_path_sources(self):
        self.assertEqual(
            self.analyze([("x.txt", b"192.0.2.1\n")], {"urls": []})[0], 400
        )
        options = {"permission_confirmed": True, "urls": [{"url": "/etc/passwd"}]}
        self.assertEqual(self.analyze([], options)[0], 400)
        self.assertEqual(self.get_json("/api/state")["phase"], "empty")

    def test_remote_url_staged_once_and_provenance_preserved(self):
        def fake_download(location, destination_dir, timeout):
            self.assertEqual(location, "https://example.test/list.txt?token=secret")
            target = destination_dir / "download.txt"
            target.write_bytes(b"192.0.2.1\n")
            return target

        options = {
            "permission_confirmed": True,
            "urls": [
                {
                    "url": "https://example.test/list.txt?token=secret",
                    "sha256": hashlib.sha256(b"192.0.2.1\n").hexdigest().upper(),
                    "license": "CC0-1.0",
                    "allowed_use": "blocklist",
                }
            ],
        }
        with mock.patch.object(
            web_ui, "read_source", side_effect=fake_download
        ) as download:
            self.assertEqual(self.analyze([], options)[0], 202)
            state = self.wait_for({"analyzed", "failed"})
            self.assertEqual(download.call_count, 1)
        self.assertEqual(state["phase"], "analyzed", state["error"])
        self.assertEqual(
            state["analysis"]["sources"][0]["location"],
            "https://example.test/list.txt?redacted",
        )
        self.assertEqual(state["analysis"]["sources"][0]["license"], "CC0-1.0")
        self.assertTrue(state["analysis"]["sources"][0]["checksum_verified"])
        self.assertNotIn("secret", json.dumps(state))

    def test_concurrent_analyze_is_rejected(self):
        started = threading.Event()
        release = threading.Event()
        actual = web_ui.normalize

        def slow_normalize(*args, **kwargs):
            started.set()
            release.wait(timeout=3)
            return actual(*args, **kwargs)

        try:
            with mock.patch.object(web_ui, "normalize", side_effect=slow_normalize):
                self.assertEqual(self.analyze([("first.txt", b"192.0.2.1\n")])[0], 202)
                self.assertTrue(started.wait(timeout=3))
                self.assertEqual(self.analyze([("second.txt", b"192.0.2.2\n")])[0], 409)
        finally:
            release.set()
        self.assertEqual(self.wait_for({"analyzed"})["phase"], "analyzed")

    def test_new_analysis_cleans_previous_temporary_job(self):
        self.analyze([("first.txt", b"192.0.2.1\n")])
        self.wait_for({"analyzed"})
        previous = Path(self.server.job.root)
        self.analyze([("second.txt", b"192.0.2.2\n")])
        self.wait_for({"analyzed"})
        self.assertFalse(previous.exists())

    def test_nested_ranges_and_single_ip_deduplication(self):
        self.analyze([("nested.txt", b"192.0.2.0/24\n192.0.2.0/25\n192.0.2.1\n")])
        state = self.wait_for({"analyzed"})
        self.assertEqual(state["analysis"]["counts"]["nested_ranges"], 1)
        self.assertEqual(
            state["analysis"]["nested_ranges"][0]["parent_range"], "192.0.2.0/24"
        )
        self.assertEqual(
            self.post_json(
                "/api/process",
                {"mode": "remove_single_ips", "output_format": "csv"},
            )[0],
            202,
        )
        self.assertEqual(self.wait_for({"ready"})["phase"], "ready")
        csv_export = self.request("/api/download/output")[1]
        self.assertIn(b"192.0.2.0/24,ipv4,network", csv_export)
        self.assertNotIn(b"192.0.2.1,ipv4,address", csv_export)

    def test_failed_export_can_be_retried_without_reupload(self):
        self.analyze([("ipv6.txt", b"2001:db8::1\n")])
        self.wait_for({"analyzed"})
        self.assertEqual(
            self.post_json(
                "/api/process", {"mode": "find", "output_format": "synology"}
            )[0],
            202,
        )
        state = self.wait_for({"failed"})
        self.assertIn("individual IPv4", state["error"])
        self.assertEqual(self.request("/api/download/output")[0], 404)
        self.assertEqual(
            self.post_json("/api/process", {"mode": "find", "output_format": "text"})[
                0
            ],
            202,
        )
        self.assertEqual(self.wait_for({"ready"})["phase"], "ready")
        self.assertEqual(self.request("/api/download/output")[1], b"2001:db8::1\n")


if __name__ == "__main__":
    unittest.main()
