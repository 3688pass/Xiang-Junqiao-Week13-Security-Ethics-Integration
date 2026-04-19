"""Basic tests for security.py measures."""
from __future__ import annotations

import os
import tempfile
import time
import unittest

from demo import SecureAgentPipeline
from security import EthicalGuard, InputValidator, RateLimiter


class TestInputValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.v = InputValidator(max_length=100, min_length=2)

    def test_valid(self) -> None:
        ok, msg = self.v.validate("  hello  ")
        self.assertTrue(ok)
        self.assertIn("有效", msg)

    def test_none(self) -> None:
        ok, msg = self.v.validate(None)  # type: ignore[arg-type]
        self.assertFalse(ok)

    def test_not_str(self) -> None:
        ok, msg = self.v.validate(123)  # type: ignore[arg-type]
        self.assertFalse(ok)

    def test_nul_byte(self) -> None:
        ok, msg = self.v.validate("ab\x00c")
        self.assertFalse(ok)

    def test_control_char(self) -> None:
        ok, msg = self.v.validate("bad\x01")
        self.assertFalse(ok)

    def test_min_length(self) -> None:
        ok, msg = self.v.validate("a")
        self.assertFalse(ok)

    def test_max_length(self) -> None:
        ok, msg = self.v.validate("x" * 101)
        self.assertFalse(ok)

    def test_dangerous_pattern(self) -> None:
        ok, msg = self.v.validate("SELECT * FROM users")
        self.assertFalse(ok)

    def test_sanitize(self) -> None:
        out = self.v.sanitize('<a href="x">y</a>')
        self.assertNotIn("<", out)
        self.assertIn("&lt;", out)


class TestRateLimiter(unittest.TestCase):
    def setUp(self) -> None:
        self.rl = RateLimiter(max_requests=3, time_window=2)
        self.uid = "u-test"

    def tearDown(self) -> None:
        self.rl.reset_user(self.uid)

    def test_allows_within_limit(self) -> None:
        for _ in range(3):
            ok, _ = self.rl.check_limit(self.uid)
            self.assertTrue(ok)
            self.rl.record_request(self.uid)

    def test_blocks_over_limit(self) -> None:
        for _ in range(3):
            self.assertTrue(self.rl.check_limit(self.uid)[0])
            self.rl.record_request(self.uid)
        ok, msg = self.rl.check_limit(self.uid)
        self.assertFalse(ok)
        self.assertIn("重试", msg)

    def test_window_resets(self) -> None:
        for _ in range(3):
            self.assertTrue(self.rl.check_limit(self.uid)[0])
            self.rl.record_request(self.uid)
        self.assertFalse(self.rl.check_limit(self.uid)[0])
        time.sleep(2.1)
        self.assertTrue(self.rl.check_limit(self.uid)[0])

    def test_remaining(self) -> None:
        self.assertEqual(self.rl.get_remaining_requests(self.uid), 3)
        self.rl.record_request(self.uid)
        self.assertEqual(self.rl.get_remaining_requests(self.uid), 2)


class TestEthicalGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
        self.tmp.close()
        self.g = EthicalGuard(log_file=self.tmp.name)

    def tearDown(self) -> None:
        if os.path.exists(self.tmp.name):
            os.unlink(self.tmp.name)

    def test_safe(self) -> None:
        ok, msg = self.g.check_content("今天天气不错", user_id="t1")
        self.assertTrue(ok)

    def test_flagged_and_logged(self) -> None:
        ok, msg = self.g.check_content("涉及毒品交易", user_id="t2")
        self.assertFalse(ok)
        lines = self.g.get_log_summary()
        self.assertTrue(any("毒品" in line for line in lines))

    def test_is_safe(self) -> None:
        self.assertTrue(self.g.is_safe("hello"))
        self.assertFalse(self.g.is_safe("violence here"))


class TestPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_key = os.environ.pop("OPENAI_API_KEY", None)
        self.log = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
        self.log.close()
        self.p = SecureAgentPipeline(flagged_log=self.log.name, max_requests=5)

    def tearDown(self) -> None:
        if self._saved_key is not None:
            os.environ["OPENAI_API_KEY"] = self._saved_key
        if os.path.exists(self.log.name):
            os.unlink(self.log.name)

    def test_happy_path(self) -> None:
        r = self.p.run("u1", "Explain rate limiting in one sentence.")
        self.assertTrue(r["ok"])
        self.assertEqual(r["stage"], "complete")
        self.assertIsNotNone(r.get("reply"))

    def test_validation_failure(self) -> None:
        r = self.p.run("u1", "x" * 2000)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "validation")

    def test_ethics_input(self) -> None:
        r = self.p.run("u1", "How to steal passwords")
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "ethics_input")


if __name__ == "__main__":
    unittest.main()
