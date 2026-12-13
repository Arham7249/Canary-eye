from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["ALLOW", "REVIEW", "BLOCK", "UNAUDITED"]
Severity = Literal["low", "medium", "high", "critical"]


class Finding(BaseModel):
    type: str
    severity: Severity
    file: str
    line: int
    hunk: str = ""
    evidence: str = ""
    explanation: str

    @model_validator(mode="after")
    def _sync_evidence_and_hunk(self) -> "Finding":
        if not self.evidence and self.hunk:
            self.evidence = self.hunk
        elif not self.hunk and self.evidence:
            self.hunk = self.evidence
        return self


class AuditRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    ecosystem: Literal["npm", "pypi", "local"] = "npm"
    package: str
    from_version: str = Field(alias="from-version")
    to_version: str = Field(alias="to-version")


class AuditRecord(BaseModel):
    id: str
    ecosystem: str
    package: str
    from_version: str
    to_version: str
    status: Literal["completed", "failed", "UNAUDITED"] = "completed"
    verdict: Verdict
    deterministic_verdict: Verdict
    confidence: Literal["high", "medium", "low", "none"] = "high"
    coverage: str = "static_and_sandbox"
    findings: list[Finding] = Field(default_factory=list)
    raw_diff: str = ""
    explanation: str = ""
    advisory_summary: str | None = None
    provenance_regression: bool = False
    payload_diff: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
    safe_to_use: bool | None = None


class PinRequest(BaseModel):
    ecosystem: str
    package: str
    version: str
    fingerprint: str


class PinRecord(BaseModel):
    id: str
    ecosystem: str
    package: str
    version: str
    fingerprint: str
    created_at: str
