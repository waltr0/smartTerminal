"""CyberShell Copilot package.

Public API. The most common task — scoring a single command — is a one-liner:

    from cybershell import assess_command
    verdict = assess_command("rm -rf /")
    print(verdict.decision, verdict.score)  # Decision.BLOCK 181

For repeated calls, construct :class:`GuardrailEngine` once and reuse ``.assess``.
The full suggestion workflow is available via :class:`SuggestionEngine`.
"""
from __future__ import annotations

__version__ = "0.2.0"

from cybershell.engine import SuggestionEngine
from cybershell.models import (
    CommandRecord,
    Decision,
    RiskAssessment,
    RiskFinding,
    RiskLevel,
    ShellContext,
    Suggestion,
    SuggestionResult,
    SuggestionStatus,
)
from cybershell.policy import Policy, PolicyRegistry
from cybershell.risk import GuardrailEngine


def assess_command(
    command: str,
    mode: str = "soc",
    context: ShellContext | None = None,
) -> RiskAssessment:
    """Assess a single shell command and return its deterministic risk verdict.

    Convenience entry point for embedding CyberShell as a library: it wires the
    packaged guardrail engine and policy registry together for the common case.
    ``mode`` selects a policy (``soc``, ``strict``, ``admin``, ``learner``,
    ``lab``); pass a :class:`ShellContext` to enable context-aware checks. For
    repeated calls in a hot loop, construct a :class:`GuardrailEngine` once and
    call ``.assess`` directly.
    """
    policy = PolicyRegistry.packaged().get(mode)
    return GuardrailEngine.packaged().assess(command, context, policy)


__all__ = [
    "CommandRecord",
    "Decision",
    "GuardrailEngine",
    "Policy",
    "PolicyRegistry",
    "RiskAssessment",
    "RiskFinding",
    "RiskLevel",
    "ShellContext",
    "Suggestion",
    "SuggestionEngine",
    "SuggestionResult",
    "SuggestionStatus",
    "__version__",
    "assess_command",
]
