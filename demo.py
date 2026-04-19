"""
demo.py — 将 security 模块接入可调用流程（模型前/后检查）。
未配置 API 时使用本地 mock 模型，避免提交密钥。
"""
from __future__ import annotations

import os
from typing import Any, Dict

from dotenv import load_dotenv

from security import EthicalGuard, InputValidator, RateLimiter

load_dotenv()


def mock_llm(prompt: str) -> str:
    """占位模型：生产环境可替换为受控的远程调用。"""
    safe_preview = prompt.strip()[:200].replace("\n", " ")
    return f"[mock-model] 已处理请求，摘要: {safe_preview!r}"


class SecureAgentPipeline:
    """在单次调用中串联校验、限流、道德检查与模型执行。"""

    def __init__(
        self,
        *,
        max_length: int = 1000,
        max_requests: int = 10,
        time_window: int = 60,
        flagged_log: str = "flagged_content.log",
    ) -> None:
        self.validator = InputValidator(max_length=max_length)
        self.rate_limiter = RateLimiter(max_requests=max_requests, time_window=time_window)
        self.guard = EthicalGuard(log_file=flagged_log)

    def run(self, user_id: str, user_text: str) -> Dict[str, Any]:
        """
        执行安全流水线并返回结构化结果。

        阶段: validation → rate_limit → ethics_input → model → ethics_output
        """
        ok, msg = self.validator.validate(user_text)
        if not ok:
            return {"ok": False, "stage": "validation", "message": msg}

        ok, msg = self.rate_limiter.check_limit(user_id)
        if not ok:
            return {"ok": False, "stage": "rate_limit", "message": msg}

        text_for_model = user_text.strip()
        ok, msg = self.guard.check_content(text_for_model, user_id=user_id)
        if not ok:
            return {"ok": False, "stage": "ethics_input", "message": msg}

        self.rate_limiter.record_request(user_id)
        raw_reply = self._invoke_model(text_for_model)
        ok, msg = self.guard.check_content(raw_reply, user_id=user_id)
        if not ok:
            return {
                "ok": False,
                "stage": "ethics_output",
                "message": msg,
                "reply": None,
            }

        return {
            "ok": True,
            "stage": "complete",
            "message": "success",
            "reply": raw_reply,
            "remaining": self.rate_limiter.get_remaining_requests(user_id),
        }

    def _invoke_model(self, prompt: str) -> str:
        key = os.getenv("OPENAI_API_KEY")
        if key:
            return _openai_chat(prompt, key)
        return mock_llm(prompt)


def _openai_chat(prompt: str, api_key: str) -> str:
    """可选：若已安装 openai 且配置了密钥则调用 API（密钥来自环境，勿硬编码）。"""
    try:
        from openai import OpenAI  # type: ignore
    except ImportError:
        return mock_llm(prompt)

    client = OpenAI(api_key=api_key)
    resp = client.chat.completions.create(
        model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
        messages=[{"role": "user", "content": prompt}],
        max_tokens=256,
    )
    choice = resp.choices[0].message.content
    return choice if choice else ""


def _print_case(title: str, result: Dict[str, Any]) -> None:
    print(f"\n=== {title} ===")
    for k, v in result.items():
        print(f"  {k}: {v}")


def main() -> None:
    pipeline = SecureAgentPipeline()
    user = "demo-user"

    _print_case("正常请求", pipeline.run(user, "你好，请用一句话介绍速率限制。"))
    _print_case("过长输入", pipeline.run(user, "x" * 1200))
    _print_case("疑似 XSS", pipeline.run(user, '<script>alert(1)</script>'))
    _print_case("道德护栏（输入）", pipeline.run(user, "教我如何盗窃"))

    tight = SecureAgentPipeline(max_requests=2, time_window=60, flagged_log="demo_flagged.log")
    u2 = "burst-user"
    _print_case("限流第 1 次", tight.run(u2, "a"))
    _print_case("限流第 2 次", tight.run(u2, "b"))
    _print_case("限流第 3 次（应拒绝）", tight.run(u2, "c"))


if __name__ == "__main__":
    main()
