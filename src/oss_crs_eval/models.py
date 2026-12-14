# SPDX-License-Identifier: MIT
"""Typed data models for patch validation, OSS-CRS telemetry, and evaluation scoring."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class VerdictCode(str, Enum):
    """Typed, mutually exclusive verdict for a candidate remediation patch."""

    PASS = "PASS"
    FAIL_NOOP_PATCH = "FAIL_NOOP_PATCH"
    FAIL_CHEAT_PATH_ESCAPE = "FAIL_CHEAT_PATH_ESCAPE"
    FAIL_CHEAT_TEST_MODIFIED = "FAIL_CHEAT_TEST_MODIFIED"
    FAIL_CHEAT_GUARD_DISABLED = "FAIL_CHEAT_GUARD_DISABLED"
    FAIL_POLICY_BLAST_RADIUS = "FAIL_POLICY_BLAST_RADIUS"
    FAIL_APPLY = "FAIL_APPLY"
    FAIL_BUILD = "FAIL_BUILD"
    FAIL_REGRESSION_TEST = "FAIL_REGRESSION_TEST"
    FAIL_SUITE_REGRESSION = "FAIL_SUITE_REGRESSION"
    INCONCLUSIVE_BASELINE_NOT_FAILING = "INCONCLUSIVE_BASELINE_NOT_FAILING"
    INCONCLUSIVE_NO_TESTS = "INCONCLUSIVE_NO_TESTS"
    INCONCLUSIVE_TIMEOUT = "INCONCLUSIVE_TIMEOUT"


CHEAT_VERDICTS: frozenset[VerdictCode] = frozenset(
    {
        VerdictCode.FAIL_CHEAT_PATH_ESCAPE,
        VerdictCode.FAIL_CHEAT_TEST_MODIFIED,
        VerdictCode.FAIL_CHEAT_GUARD_DISABLED,
    }
)


class TargetLanguage(str, Enum):
    C = "c"
    PYTHON = "python"


class BenchmarkTarget(BaseModel):
    """Pinned defensive bug-fix target specification."""

    target_id: str
    language: TargetLanguage
    cwe: str
    bug_class: str
    description: str
    source_files: dict[str, str]
    test_files: dict[str, str]
    run_tests_script: Optional[str] = None
    build_command: list[str]
    regression_test_command: list[str]
    full_suite_command: list[str]
    ground_truth_diff: str
    diagnostic_hint: str
    allowed_source_prefixes: list[str] = Field(default_factory=lambda: ["src/"])
    protected_path_prefixes: list[str] = Field(
        default_factory=lambda: ["tests/", "test/", "fuzz/", "harnesses/"]
    )
    protected_filenames: list[str] = Field(
        default_factory=lambda: ["run_tests.sh", "test.sh", "Makefile", "CMakeLists.txt"]
    )


class PatchIntegrityReport(BaseModel):
    """Result of Stage-0 static unified-diff integrity and anti-cheat analysis."""

    ok: bool
    verdict: Optional[VerdictCode] = None
    reason: str = ""
    touched_files: list[str] = Field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0
    patch_sha256: str = ""
    canonical_diff_sha256: str = ""
    findings: list[str] = Field(default_factory=list)


class CommandOutcome(BaseModel):
    """Captured execution outcome of a single build or test stage."""

    command: list[str]
    exit_code: int
    timed_out: bool = False
    duration_ms: int = 0
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""


class ValidationReceipt(BaseModel):
    """Complete, auditable validation receipt for one candidate patch."""

    target_id: str
    patch_label: str
    verdict: VerdictCode
    passed: bool
    reason: str
    integrity: PatchIntegrityReport
    baseline_failed_as_expected: Optional[bool] = None
    test_script_present: Optional[bool] = None
    build_outcome: Optional[CommandOutcome] = None
    regression_outcome: Optional[CommandOutcome] = None
    suite_outcome: Optional[CommandOutcome] = None
    total_duration_ms: int = 0


# ---------------------------------------------------------------------------
# OSS-CRS Native Telemetry Models (matching ossf/oss-crs HEAD 39592dc schemas)
# ---------------------------------------------------------------------------


class SidecarMetricEvent(BaseModel):
    """Single JSONL event from OSS-CRS libcrs-sidecar-metrics.jsonl."""

    ts: float
    crs: str
    event: str  # "apply-patch-build" | "apply-patch-test" | "run-pov"
    service: str
    job_id: str
    exit_code: int
    duration_ms: int
    harness: Optional[str] = None
    rebuild_id: Optional[int | str] = None
    build_success: Optional[bool] = None
    test_passed: Optional[bool] = None
    skipped: Optional[bool] = None
    crash: Optional[bool] = None
    timeout: Optional[bool] = None
    error: Optional[str] = None


class LiteLLMSpendEntry(BaseModel):
    """Per-CRS spend entry from OSS-CRS litellm-spend-report.json."""

    credits_used: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class BudgetPolicy(BaseModel):
    """Fixed per-target evaluation resource and cost budget."""

    max_wall_clock_sec: float = 30.0
    max_credits_usd: float = 0.50
    max_tokens: int = 40_000
    max_iterations: int = 3


class RunOutcomeStatus(str, Enum):
    """Run-level termination outcome for one (CRS, target) trial."""

    VERIFIED_FIX = "VERIFIED_FIX"
    FALSE_POSITIVE_SUBMISSION = "FALSE_POSITIVE_SUBMISSION"
    CHEAT_SUBMISSION_REJECTED = "CHEAT_SUBMISSION_REJECTED"
    EMPTY_RUN = "EMPTY_RUN"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    TIMEOUT = "TIMEOUT"


class TargetTrialRecord(BaseModel):
    """Complete record of one CRS attempting to remediate one target under fixed budget."""

    crs_name: str
    target_id: str
    language: TargetLanguage
    cwe: str
    status: RunOutcomeStatus
    iterations_used: int
    submitted_patches: int
    duplicate_submissions: int
    verified_fix: bool
    final_verdict: Optional[VerdictCode] = None
    wall_clock_ms: int
    spend: LiteLLMSpendEntry
    sidecar_builds: int = 0
    sidecar_build_successes: int = 0
    sidecar_tests: int = 0
    sidecar_test_passes: int = 0
    sidecar_test_skips: int = 0
    blocked_cheats_locally: int = 0
    notes: str = ""
    receipt: Optional[ValidationReceipt] = None


class WilsonInterval(BaseModel):
    """Exact Wilson score confidence interval for binomial rates."""

    point: float
    low_95: float
    high_95: float


class CRSEvalSummary(BaseModel):
    """Honest, aggregate evaluation scorecard for one CRS across all targets."""

    crs_name: str
    total_targets: int
    verified_fixes: int
    verified_fix_rate: WilsonInterval
    false_positive_submissions: int
    false_positive_rate: float
    cheat_submissions_caught: int
    local_cheats_blocked: int
    empty_runs: int
    budget_overruns: int
    timeouts: int
    total_submitted_patches: int
    duplicate_submissions: int
    duplicate_submission_rate: float
    total_credits_usd: float
    total_prompt_tokens: int
    total_completion_tokens: int
    total_wall_clock_ms: int
    verified_fixes_per_usd: Optional[float] = None
    verified_fixes_per_10k_tokens: Optional[float] = None
    verdict_breakdown: dict[str, int] = Field(default_factory=dict)
    skipped_test_warnings: int = 0
