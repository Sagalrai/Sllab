import io
import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from repair.ai_engine import GeminiRequestError, repair


REPLACEMENT = (
    "export function login(db, username, passwordHash) {\n"
    "  return db.prepare('SELECT id FROM users WHERE username = ? AND password_hash = ?')"
    ".get(username, passwordHash) || null;\n}"
)
FINDING = {
    "category": "SQL Injection",
    "severity": "high",
    "confidence": "high",
    "rule_id": "phoenix.sql-injection",
    "file": "lib/auth.mjs",
    "line": 2,
    "message": "Untrusted input reaches a database query.",
    "evidence": "db.prepare(query)",
    "root_cause": "Request input is interpolated into SQL.",
    "impact": "An attacker may change the query.",
    "recommended_fix": "Use a parameterized query.",
    "security_property": "Input remains data.",
}
ASSESSMENT = {
    "assessment": "CONFIRMED",
    "confidence": "high",
    "root_cause": "Request input is interpolated into SQL.",
    "evidence": "The request value reaches the query.",
}


def success_response(replacement=REPLACEMENT):
    response = MagicMock()
    response.__enter__.return_value.read.return_value = json.dumps({
        "candidates": [{
            "content": {
                "parts": [{
                    "text": json.dumps({
                        "replacement": replacement,
                        "explanation": "Values are now bound separately.",
                        "remaining_risks": "Other query paths need review.",
                    })
                }]
            }
        }]
    }).encode()
    return response


def http_error(code, *, headers=None, status="", message=""):
    body = json.dumps({
        "error": {"status": status, "message": message}
    }).encode()
    return HTTPError(
        "https://example.invalid/", code, "test response", headers or {}, io.BytesIO(body)
    )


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
        urlopen.return_value = success_response()

        result = repair("vulnerable snippet", FINDING, ASSESSMENT)

        self.assertEqual(result["replacement"], REPLACEMENT)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("X-goog-api-key"), "test-key-not-for-logging")
        self.assertNotIn("test-key-not-for-logging", request.full_url)
        self.assertIn("gemini-2.5-flash:generateContent", request.full_url)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 30)
        urlopen.assert_called_once()

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_retries_a_timeout_with_exponential_backoff(self, urlopen, sleep):
        urlopen.side_effect = [TimeoutError("timeout"), success_response()]
        on_retry = MagicMock()

        self.assertEqual(
            repair("snippet", FINDING, ASSESSMENT, on_retry=on_retry)["replacement"],
            REPLACEMENT,
        )

        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(1)
        on_retry.assert_called_once_with(1, 1, "timeout")

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_retries_temporary_network_errors_and_redacts_details(self, urlopen, sleep):
        urlopen.side_effect = URLError("failed with test-key-not-for-logging")

        with self.assertRaises(GeminiRequestError) as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "network")
        self.assertTrue(error.exception.retryable)
        self.assertEqual(error.exception.attempts, 3)
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])
        self.assertNotIn("test-key-not-for-logging", str(error.exception))
        self.assertIn("3 times", str(error.exception))

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_retries_server_errors_before_returning_a_success(self, urlopen, sleep):
        urlopen.side_effect = [
            http_error(503),
            http_error(503),
            success_response(),
        ]

        self.assertEqual(repair("snippet", FINDING, ASSESSMENT)["replacement"], REPLACEMENT)

        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_honors_retry_after_for_rate_limits(self, urlopen, sleep):
        urlopen.side_effect = [
            http_error(429, headers={"Retry-After": "4"}),
            success_response(),
        ]

        self.assertEqual(repair("snippet", FINDING, ASSESSMENT)["replacement"], REPLACEMENT)

        sleep.assert_called_once_with(4.0)
        self.assertEqual(urlopen.call_count, 2)

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_honors_google_retry_info_when_header_is_missing(self, urlopen, sleep):
        error = HTTPError(
            "https://example.invalid/",
            429,
            "rate limit",
            {},
            io.BytesIO(json.dumps({
                "error": {
                    "status": "RESOURCE_EXHAUSTED",
                    "details": [{
                        "@type": "type.googleapis.com/google.rpc.RetryInfo",
                        "retryDelay": "3s",
                    }],
                }
            }).encode()),
        )
        urlopen.side_effect = [error, success_response()]

        self.assertEqual(repair("snippet", FINDING, ASSESSMENT)["replacement"], REPLACEMENT)

        sleep.assert_called_once_with(3.0)

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_does_not_retry_authentication_errors(self, urlopen, sleep):
        urlopen.side_effect = http_error(403, message="permission denied")

        with self.assertRaisesRegex(GeminiRequestError, "could not verify its API key") as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "authentication")
        self.assertFalse(error.exception.retryable)
        urlopen.assert_called_once()
        sleep.assert_not_called()
        self.assertNotIn("test-key-not-for-logging", str(error.exception))

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_api_key_invalid_response_is_classified_as_authentication(self, urlopen, sleep):
        urlopen.side_effect = http_error(
            400,
            status="API_KEY_INVALID",
            message="API key not valid",
        )

        with self.assertRaises(GeminiRequestError) as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "authentication")
        self.assertFalse(error.exception.retryable)
        urlopen.assert_called_once()
        sleep.assert_not_called()

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_unavailable_model_has_a_clear_non_retryable_error(self, urlopen, sleep):
        urlopen.side_effect = http_error(404)

        with self.assertRaisesRegex(GeminiRequestError, "model is not available") as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "model_unavailable")
        self.assertFalse(error.exception.retryable)
        urlopen.assert_called_once()
        sleep.assert_not_called()

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_bad_model_name_in_request_error_is_classified_as_unavailable(self, urlopen, sleep):
        urlopen.side_effect = http_error(
            400,
            status="INVALID_ARGUMENT",
            message="Model gemini-invalid is not supported for generateContent.",
        )

        with self.assertRaises(GeminiRequestError) as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "model_unavailable")
        self.assertFalse(error.exception.retryable)
        urlopen.assert_called_once()
        sleep.assert_not_called()

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_permanent_request_errors_are_not_retried(self, urlopen, sleep):
        urlopen.side_effect = http_error(400, message="invalid request")

        with self.assertRaisesRegex(GeminiRequestError, "rejected the repair request"):
            repair("snippet", FINDING, ASSESSMENT)

        urlopen.assert_called_once()
        sleep.assert_not_called()

    @patch("repair.ai_engine.time.sleep")
    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_does_not_retry_before_a_long_rate_limit_instruction(self, urlopen, sleep):
        urlopen.side_effect = http_error(429, headers={"Retry-After": "120"})

        with self.assertRaises(GeminiRequestError) as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "rate_limit")
        self.assertTrue(error.exception.retryable)
        self.assertEqual(error.exception.retry_after, 120)
        urlopen.assert_called_once()
        sleep.assert_not_called()

    def test_missing_key_fails_before_network_request(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}), patch(
            "repair.ai_engine.urllib.request.urlopen"
        ) as urlopen:
            with self.assertRaisesRegex(GeminiRequestError, "Gemini is not configured"):
                repair("snippet", FINDING, ASSESSMENT)
        urlopen.assert_not_called()

    @patch("repair.ai_engine.urllib.request.urlopen")
    def test_malformed_model_response_is_rejected_without_retry(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "candidates": [{
                "content": {"parts": [{"text": '{"other":"value"}'}]}
            }]
        }).encode()
        urlopen.return_value = response

        with self.assertRaisesRegex(GeminiRequestError, "could not read") as error:
            repair("snippet", FINDING, ASSESSMENT)

        self.assertEqual(error.exception.kind, "invalid_response")
        self.assertFalse(error.exception.retryable)
        urlopen.assert_called_once()


if __name__ == "__main__":
    unittest.main()
