"""
Pluggable AI provider.
  - local          : free, offline heuristics (always available)
  - openai_compat  : any OpenAI-compatible chat API (e.g. local Ollama/LM Studio)
  - none           : AI disabled; core filters still protect the chat

The system NEVER hard-depends on a paid API.
"""
import json
from abc import ABC, abstractmethod
from . import config, filters, utils, log


class Verdict:
    def __init__(self, is_spam: bool, confidence: float, reasons: list[str], provider: str):
        self.is_spam = is_spam
        self.confidence = round(confidence, 3)
        self.reasons = reasons
        self.provider = provider

    def to_json(self):
        return json.dumps({
            "is_spam": self.is_spam, "confidence": self.confidence,
            "reasons": self.reasons, "provider": self.provider,
        })


class AIProvider(ABC):
    @abstractmethod
    def analyze(self, text: str, ctx: dict | None = None) -> Verdict:
        ...


class LocalHeuristicProvider(AIProvider):
    """Offline heuristic "AI". Uses the same signal scorer as the filters."""
    def analyze(self, text: str, ctx: dict | None = None):
        analysis = filters.analyze_text(text)
        score, reasons = filters.signal_score(text, analysis)
        # Threshold: heuristics alone are a hint, not proof, so we only flag
        # strong cases; borderline ones are surfaced for human review instead.
        is_spam = score >= 0.45
        return Verdict(is_spam, score, reasons, "local-heuristic")


class OpenAICompatibleProvider(AIProvider):
    """Optional: route to a local/free OpenAI-compatible model."""
    PROMPT = (
        "Ты — модератор Telegram-сообщества. Оцени сообщение на спам, "
        "рекламу, мошенничество или оскорбления. Ответь ТОЛЬКО JSON вида: "
        '{"is_spam": true/false, "confidence": 0.0-1.0, "reasons": ["..."]}.'
        "\nСообщение: {text}"
    )

    def __init__(self):
        import requests  # local import keeps deps optional
        self._requests = requests

    def analyze(self, text: str, ctx: dict | None = None):
        try:
            payload = {
                "model": config.AI_MODEL,
                "messages": [{"role": "user", "content": self.PROMPT.format(text=text[:2000])}],
                "temperature": 0,
                "response_format": {"type": "json_object"},
            }
            headers = {"Content-Type": "application/json"}
            if config.AI_API_KEY:
                headers["Authorization"] = f"Bearer {config.AI_API_KEY}"
            r = self._requests.post(
                f"{config.AI_BASE_URL.rstrip('/')}/chat/completions",
                json=payload, headers=headers, timeout=20,
            )
            data = r.json()
            content = data["choices"][0]["message"]["content"]
            obj = json.loads(content)
            return Verdict(
                bool(obj.get("is_spam", False)),
                float(obj.get("confidence", 0.5)),
                obj.get("reasons", []),
                "openai_compat",
            )
        except Exception as e:  # network/parse failure -> safe fallback
            log.warning("AI provider error, falling back to local: %s", e)
            return LocalHeuristicProvider().analyze(text, ctx)


_PROVIDER = None


def get_ai_provider() -> AIProvider | None:
    global _PROVIDER
    if not config.AI_ENABLED:
        return None
    if _PROVIDER is None:
        if config.AI_PROVIDER == "openai_compat":
            try:
                _PROVIDER = OpenAICompatibleProvider()
            except Exception as e:
                log.warning("Failed to init AI provider, using local: %s", e)
                _PROVIDER = LocalHeuristicProvider()
        else:
            _PROVIDER = LocalHeuristicProvider()
    return _PROVIDER
