"""CortexFlow - an agentic CI/CD guard: detects pipeline supply-chain attacks and heals pipeline failures."""
from .agent import LLMAgent, RuleAgent, Toolbox
from .approvals import ApprovalQueue
from .detectors import blast_radius, scan_repo, scan_text
from .failures import classify
from .llm import LLMClient, analyze_log
from .llm import review_workflow as analyze_workflow
from .redact import redact

__version__ = "1.0.0"
__all__ = ["analyze_log", "analyze_workflow", "scan_text", "scan_repo", "blast_radius", "classify", "redact",
           "LLMClient", "Toolbox", "RuleAgent", "LLMAgent", "ApprovalQueue"]
