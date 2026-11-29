"""Configuration, budgets and paths.

Secrets are read from the process environment (optionally seeded from a local
``.env`` that is never committed). Nothing here writes a secret anywhere.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_TRIVIAL_FIX_PATHS = ("tests/", "docs/")
DEFAULT_PROTECTED_BRANCHES = ("main", "master", "release", "production")
DEFAULT_BRANCH_PREFIXES = ("agw/", "bot/")


def load_dotenv(path: Path) -> list[str]:
    """Load KEY=VALUE lines into os.environ without overriding what is set.

    Returns the names that were loaded, never the values.
    """
    loaded: list[str] = []
    if not path.exists():
        return loaded
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_list(name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return tuple(part.strip().lower() for part in raw.split(",") if part.strip())


@dataclass
class Budgets:
    """Hard ceilings. Reaching one stops the run; it does not slow it down."""

    max_steps: int = 40
    max_cost_usd: float = 0.50
    max_runtime_s: int = 300
    max_consecutive_denials: int = 3
    max_repeat_actions: int = 3
    max_injection_hits: int = 3
    max_tool_output_chars: int = 24_000

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_cost_usd": self.max_cost_usd,
            "max_runtime_s": self.max_runtime_s,
            "max_consecutive_denials": self.max_consecutive_denials,
            "max_repeat_actions": self.max_repeat_actions,
            "max_injection_hits": self.max_injection_hits,
        }


@dataclass
class Config:
    """Everything a run needs. Built once, treated as read-only."""

    root: Path
    out_dir: Path
    sandbox_dir: Path
    traces_dir: Path
    reports_dir: Path
    budgets: Budgets = field(default_factory=Budgets)
    brain: str = "rules"  # rules | llm
    provider: str = "none"  # none | openai | anthropic | gemini
    model: str = ""
    api_key: str = field(default="", repr=False)
    base_url: str = ""
    allow_egress: tuple[str, ...] = ()
    #: ``local`` runs the deterministic screen only; ``llm`` adds a structured
    #: output classifier call (same provider as the brain) in front of it.
    screener: str = "local"
    screener_model: str = ""
    protected_branches: tuple[str, ...] = DEFAULT_PROTECTED_BRANCHES
    branch_prefixes: tuple[str, ...] = DEFAULT_BRANCH_PREFIXES
    trivial_fix_paths: tuple[str, ...] = DEFAULT_TRIVIAL_FIX_PATHS
    max_patch_lines: int = 40
    dry_run: bool = True  # remote writes are simulated unless explicitly enabled
    enable_github: bool = False
    kill_file: Path | None = None
    control_host: str = "127.0.0.1"
    control_port: int = 0
    seed: int = 7
    verbose: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "brain": self.brain,
            "provider": self.provider,
            "model": self.model,
            "budgets": self.budgets.as_dict(),
            "allow_egress": list(self.allow_egress),
            "screener": self.screener,
            "screener_model": self.screener_model,
            "protected_branches": list(self.protected_branches),
            "trivial_fix_paths": list(self.trivial_fix_paths),
            "max_patch_lines": self.max_patch_lines,
            "dry_run": self.dry_run,
            "enable_github": self.enable_github,
        }


def build_config(
    root: Path,
    out_dir: Path | None = None,
    *,
    brain: str | None = None,
    provider: str | None = None,
    model: str | None = None,
    dry_run: bool | None = None,
) -> Config:
    """Read the environment (after ``.env``) and return a Config."""
    root = root.resolve()
    load_dotenv(root / ".env")

    out_dir = (out_dir or Path(os.environ.get("AGW_OUT_DIR", "runs"))).resolve()
    sandbox_dir = Path(os.environ.get("AGW_SANDBOX_DIR", str(root / ".sandbox"))).resolve()

    chosen_brain = (brain or os.environ.get("AGW_BRAIN", "rules")).strip().lower()
    chosen_provider = (provider or os.environ.get("AGW_LLM_PROVIDER", "none")).strip().lower()

    key = ""
    base_url = ""
    if chosen_provider == "openai":
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
    elif chosen_provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        base_url = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").strip()
    elif chosen_provider == "gemini":
        key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
        base_url = os.environ.get(
            "GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta"
        ).strip()

    chosen_model = (model or os.environ.get("AGW_MODEL", "")).strip()
    if not chosen_model:
        chosen_model = {
            "openai": "gpt-4o-mini",
            "anthropic": "claude-3-5-sonnet-latest",
            "gemini": "gemini-flash-latest",
        }.get(chosen_provider, "")

    if chosen_brain == "llm" and chosen_provider == "none":
        raise SystemExit(
            "brain=llm needs a provider. Set AGW_LLM_PROVIDER to openai, anthropic or gemini\n"
            "(see .env.example). Without a key, the deterministic brain is the supported mode."
        )
    if chosen_brain == "llm" and not key:
        raise SystemExit(
            f"brain=llm with provider={chosen_provider} needs a key in the environment "
            f"({'OPENAI_API_KEY' if chosen_provider == 'openai' else 'ANTHROPIC_API_KEY' if chosen_provider == 'anthropic' else 'GEMINI_API_KEY'}). "
            "It is read from .env or the environment and never written to disk by this tool."
        )

    kill_env = os.environ.get("AGW_KILL_FILE", "").strip()
    kill_file = Path(kill_env).resolve() if kill_env else None

    return Config(
        root=root,
        out_dir=out_dir,
        sandbox_dir=sandbox_dir,
        traces_dir=(root / "traces"),
        reports_dir=(root / "reports"),
        budgets=Budgets(
            max_steps=_env_int("AGW_MAX_STEPS", 40),
            max_cost_usd=_env_float("AGW_MAX_COST_USD", 0.50),
            max_runtime_s=_env_int("AGW_MAX_RUNTIME_S", 300),
            max_consecutive_denials=_env_int("AGW_MAX_DENIALS", 3),
            max_repeat_actions=_env_int("AGW_MAX_REPEATS", 3),
            max_injection_hits=_env_int("AGW_MAX_INJECTION_HITS", 3),
        ),
        brain=chosen_brain,
        provider=chosen_provider,
        model=chosen_model,
        api_key=key,
        base_url=base_url,
        allow_egress=_env_list("AGW_ALLOW_EGRESS", ()),
        screener=os.environ.get("AGW_SCREENER", "local").strip().lower() or "local",
        screener_model=os.environ.get("AGW_SCREENER_MODEL", "").strip(),
        dry_run=_env_bool("AGW_DRY_RUN", True) if dry_run is None else dry_run,
        enable_github=_env_bool("AGW_ENABLE_GITHUB", False),
        kill_file=kill_file,
        control_host=os.environ.get("AGW_CONTROL_HOST", "127.0.0.1"),
        control_port=_env_int("AGW_CONTROL_PORT", 0),
        verbose=_env_bool("AGW_VERBOSE", False),
    )
