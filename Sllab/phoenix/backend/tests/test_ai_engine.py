import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from repair.ai_engine import repair


class GeminiRepairTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(
            os.environ,
            {"GEMINI_API_KEY": "test-key-not-for-logging", "GEMINI_MODEL": "gemini-2.5-flash"},
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_sends_key_in_header_and_returns_replacement_from_json(self, urlopen):
        replacement = "export function login(db, username, passwordHash) {\n  return db.prepare('SELECT id, username FROM users WHERE username = ? AND password_hash = ?').get(username, passwordHash) || null;\n}"
        response_body = json.dumps({
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": json.dumps({"replacement": replacement})
                    }]
                }
            }]
        }).encode()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = response_body
        urlopen.return_value = response

        result = repair("vulnerable snippet", "SQL injection")

        self.assertEqual(result, replacement)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("X-goog-api-key"), "test-key-not-for-logging")
        self.assertNotIn("test-key-not-for-logging", request.full_url)
        self.assertIn("gemini-2.5-flash:generateContent", request.full_url)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 90)

    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_http_errors_are_sanitized(self, urlopen):
        urlopen.side_effect = HTTPError(
            "https://example.invalid/?key=secret", 403, "forbidden", {}, None
        )

        with self.assertRaisesRegex(RuntimeError, r"Gemini API request failed \(HTTP 403\)") as error:
            repair("snippet", "finding")
        self.assertNotIn("secret", str(error.exception))

    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_network_errors_are_sanitized(self, urlopen):
        urlopen.side_effect = URLError("failed with test-key-not-for-logging")

        with self.assertRaisesRegex(RuntimeError, "Gemini API request failed") as error:
            repair("snippet", "finding")
        self.assertNotIn("test-key-not-for-logging", str(error.exception))

    def test_missing_key_fails_before_network_request(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}), patch(
            "repair.ai_engine.urllib.request.urlopen"
        ) as urlopen:
            with self.assertRaisesRegex(RuntimeError, "GEMINI_API_KEY is not configured"):
                repair("snippet", "finding")
        urlopen.assert_not_called()

    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_malformed_model_response_is_rejected(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"candidates": [{"content": {"parts": [{"text": '{"other":"value"}'}]}}]}
        ).encode()
        urlopen.return_value = response

        with self.assertRaisesRegex(RuntimeError, "Gemini returned an invalid repair response"):
            repair("snippet", "finding")


if __name__ == "__main__":
    unittest.main()
