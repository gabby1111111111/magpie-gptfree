import os
import unittest
from unittest import mock

import proxy_config
from proxy_config import (
    PROXY_ENV_KEYS,
    ProxyConnectionError,
    format_proxy_aware_error,
    is_proxy_connection_error,
    mask_proxy_url,
    redact_proxy_secrets,
    resolve_proxy,
)


class ProxyConfigTest(unittest.TestCase):
    def setUp(self):
        self._saved = {key: os.environ.get(key) for key in PROXY_ENV_KEYS}
        for key in PROXY_ENV_KEYS:
            os.environ.pop(key, None)
        # Never hit the real network: no local proxy port is listening.
        self._socket_patch = mock.patch.object(
            proxy_config.socket, "create_connection", side_effect=OSError("closed")
        )
        self._socket_patch.start()

    def tearDown(self):
        self._socket_patch.stop()
        for key in PROXY_ENV_KEYS:
            os.environ.pop(key, None)
        for key, value in self._saved.items():
            if value is not None:
                os.environ[key] = value

    def test_resolve_proxy_prefers_explicit_then_standard_then_magpie(self):
        self.assertEqual(resolve_proxy(), "")
        self.assertEqual(resolve_proxy("http://127.0.0.1:1111"), "http://127.0.0.1:1111")
        os.environ["MAGPIE_HTTPS_PROXY"] = "http://127.0.0.1:2260"
        self.assertEqual(resolve_proxy(), "http://127.0.0.1:2260")
        os.environ["MAGPIE_HTTP_PROXY"] = "http://127.0.0.1:2261"
        self.assertEqual(resolve_proxy(), "http://127.0.0.1:2260")
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:7890"
        self.assertEqual(resolve_proxy(), "http://127.0.0.1:7890")
        self.assertEqual(resolve_proxy("http://127.0.0.1:1111"), "http://127.0.0.1:1111")

    def test_resolve_proxy_reads_magpie_all_proxy(self):
        os.environ["MAGPIE_ALL_PROXY"] = "http://127.0.0.1:2262"
        self.assertEqual(resolve_proxy(), "http://127.0.0.1:2262")

    def test_mask_proxy_url(self):
        self.assertEqual(mask_proxy_url(""), "")
        self.assertEqual(mask_proxy_url("http://127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(
            mask_proxy_url("http://user:s3cret@127.0.0.1:2260"),
            "http://user:***@127.0.0.1:2260",
        )
        self.assertEqual(
            mask_proxy_url("http://user@proxy.example.com:8080"),
            "http://***@proxy.example.com:8080",
        )
        self.assertEqual(mask_proxy_url("not a url"), "[invalid-proxy-url]")

    def test_redact_proxy_secrets(self):
        raw = "http://user:s3cret@127.0.0.1:2260"
        text = f"connect failed for {raw} (user:s3cret@127.0.0.1:2260)"
        redacted = redact_proxy_secrets(text, raw)
        self.assertNotIn("s3cret", redacted)
        self.assertNotIn(raw, redacted)
        self.assertIn("127.0.0.1:2260", redacted)
        self.assertEqual(redact_proxy_secrets("nothing secret here", raw), "nothing secret here")
        self.assertEqual(redact_proxy_secrets(text, ""), text)

    def test_is_proxy_connection_error(self):
        self.assertTrue(is_proxy_connection_error(Exception("Failed to connect to 127.0.0.1 port 2260: Connection refused")))
        self.assertTrue(is_proxy_connection_error(Exception("407 Proxy Authentication Required")))
        self.assertTrue(is_proxy_connection_error(Exception("proxy: connect timed out")))
        self.assertFalse(is_proxy_connection_error(Exception("HTTP 401 Unauthorized")))
        self.assertFalse(is_proxy_connection_error(Exception("upstream rate limit exceeded")))
        self.assertFalse(is_proxy_connection_error(Exception("")))

    def test_format_proxy_aware_error_names_dead_proxy(self):
        proxy = "http://user:s3cret@127.0.0.1:2260"
        message, code = format_proxy_aware_error(
            Exception("Failed to connect to 127.0.0.1 port 2260: Connection refused"), proxy
        )
        self.assertEqual(code, "proxy_failure")
        self.assertIn("代理", message)
        self.assertIn("127.0.0.1:2260", message)
        self.assertNotIn("s3cret", message)
        self.assertNotIn(proxy, message)

    def test_format_proxy_aware_error_keeps_upstream_errors_and_redacts(self):
        proxy = "http://user:s3cret@127.0.0.1:2260"
        message, code = format_proxy_aware_error(
            Exception(f"HTTP 403 from upstream via {proxy}"), proxy
        )
        self.assertEqual(code, "")
        self.assertNotIn("s3cret", message)
        self.assertNotIn(proxy, message)
        plain, code2 = format_proxy_aware_error(Exception("boom"), "")
        self.assertEqual((plain, code2), ("boom", ""))

    def test_proxy_connection_error_masks_proxy_url(self):
        err = ProxyConnectionError("fail", "http://user:s3cret@127.0.0.1:2260")
        self.assertNotIn("s3cret", str(err.proxy_url))
        self.assertIn("127.0.0.1:2260", err.proxy_url)


if __name__ == "__main__":
    unittest.main()
