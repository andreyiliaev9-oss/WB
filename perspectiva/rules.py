"""
Rule engine. Evaluates the configurable moderation rules (the "constructor")
against an incoming message.
"""
import re
from . import utils, filters as fmod

# Match types understood by the engine.
MATCH_TYPES = ["contains", "exact", "starts", "regex", "link", "domain", "repetition", "flood"]


class MessageContext:
    """Pre-computed view of a message, shared by all rules."""
    def __init__(self, text: str, analysis: dict | None = None):
        self.text = text or ""
        self.lowered = self.text.lower()
        self.condensed = (analysis or fmod.analyze_text(self.text))["condensed"]
        self.analysis = analysis or fmod.analyze_text(self.text)


def rule_matches(rule: dict, ctx: MessageContext) -> bool:
    """Return True if `rule` matches the message context `ctx`."""
    mtype = rule["match_type"]
    pattern = rule["pattern"]
    if mtype in ("contains", "phrase"):
        cp = utils.condense_pattern(pattern)
        # Whole-word/phrase containment plus raw substring (for multi-word).
        if cp and cp in ctx.condensed:
            return True
        return pattern.lower().strip() in ctx.lowered
    if mtype == "exact":
        cp = utils.condense_pattern(pattern)
        if cp and cp == ctx.condensed:
            return True
        return pattern.lower().strip() == ctx.lowered.strip()
    if mtype == "starts":
        cp = utils.condense_pattern(pattern)
        if cp and ctx.condensed.startswith(cp):
            return True
        return ctx.lowered.startswith(pattern.lower().strip())
    if mtype == "regex":
        try:
            return re.search(pattern, ctx.text, re.IGNORECASE | re.UNICODE) is not None
        except re.error:
            return False
    if mtype == "link":
        # pattern may be a domain keyword or a full/partial URL fragment
        needle = pattern.lower().strip()
        for url, domain in ctx.analysis["urls"]:
            if needle in url.lower() or needle in domain:
                return True
        return False
    if mtype == "domain":
        needle = pattern.lower().strip().lstrip("*").lstrip(".")
        for _, domain in ctx.analysis["urls"]:
            if domain == needle or domain.endswith("." + needle) or domain.endswith(needle):
                return True
        return False
    # repetition / flood are handled by the monitor, not here.
    return False


def evaluate_rules(rules: list, ctx: MessageContext) -> list[dict]:
    """Return the list of enabled rules that match the message."""
    hits = []
    for raw in rules:
        rule = dict(raw) if not isinstance(raw, dict) else raw
        if not rule.get("enabled", 1):
            continue
        if rule["match_type"] in ("repetition", "flood"):
            continue  # handled by the monitor
        try:
            if rule_matches(rule, ctx):
                hits.append(rule)
        except Exception:
            continue
    return hits
