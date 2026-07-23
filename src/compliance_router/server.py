"""MCP server for compliance-aware screening and routing.

Run directly:            python -m compliance_router.server
Register in Claude Code: claude mcp add compliance-router -- python -m compliance_router.server

Exposes three tools:
  screen_text(text)          -> findings, classification, redacted text
  route_request(text, task)  -> routing decision under the policy, plus audit
  get_audit_log()            -> audit records for this session (hashes, not text)
"""

from __future__ import annotations

from dataclasses import asdict

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "The MCP layer requires the 'mcp' package. Install with: pip install 'mcp>=1.0'"
    ) from exc

from .core import AuditLog, classify, redact, screen
from .policy import Policy

mcp = FastMCP("compliance-router")
_policy = Policy()
_audit = AuditLog()


@mcp.tool()
def screen_text(text: str) -> dict:
    """Screen text for PHI/PII. Returns entity findings (types and spans,
    never raw values), a document classification (clean, sensitive,
    restricted), and a redacted copy of the text."""
    findings = screen(text)
    return {
        "classification": classify(findings),
        "findings": [asdict(f) for f in findings],
        "redacted_text": redact(text, findings),
    }


@mcp.tool()
def route_request(text: str, task: str = "general") -> dict:
    """Decide where a request may be sent under the routing policy.
    Screens the text, classifies it, applies the policy rule, redacts if
    the rule requires it, and writes an audit record. Returns the target
    tier, allowed models, the action taken, and the text safe to forward."""
    findings = screen(text)
    cls = classify(findings)
    decision = _policy.decide(cls)

    forward_text = text
    if decision.action == "redact_then_route":
        forward_text = redact(text, findings)
    elif decision.action == "block":
        forward_text = ""

    if decision.audit_required:
        _audit.record(text, cls, findings, decision.tier, decision.action)

    return {
        "task": task,
        "classification": cls,
        "tier": decision.tier,
        "allowed_models": decision.models,
        "action": decision.action,
        "entity_types_found": sorted({f.type for f in findings}),
        "forward_text": forward_text,
    }


@mcp.tool()
def get_audit_log() -> list[dict]:
    """Return this session's audit records. Records hold entity types and a
    SHA-256 of the original text, never the text itself."""
    return _audit.entries()


if __name__ == "__main__":
    mcp.run()
