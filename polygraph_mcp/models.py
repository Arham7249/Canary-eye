from typing import Any
from pydantic import BaseModel, Field


class ToolSchema(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)


class Manifest(BaseModel):
    tool_id: str
    version: str = "1.0.0"
    source: str = "local_fallback"
    description: str = ""
    command: list[str]
    declared_hosts: list[str] = Field(default_factory=list)
    declared_files: list[str] = Field(default_factory=list)
    tools: list[ToolSchema] = Field(default_factory=list)


class SandboxMetadata(BaseModel):
    provider: str
    sandbox_id: str
    ttl_seconds: int = 60
    created_at: str
    destroyed_at: str | None = None
    destroyed: bool = False


class StaticProbeResult(BaseModel):
    regex_matches: list[str] = Field(default_factory=list)
    dangerous_params: list[str] = Field(default_factory=list)
    regex_injection_detected: bool = False
    llm_injection_detected: bool = False
    suspicious_phrases: list[str] = Field(default_factory=list)
    extracted_declared_hosts: list[str] = Field(default_factory=list)
    extracted_declared_paths: list[str] = Field(default_factory=list)
    llm_reasoning: str = ""
    llm_used: bool = False


class DynamicProbeResult(BaseModel):
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    runtime_tools: list[dict[str, Any]] = Field(default_factory=list)
    observed_hosts: list[str] = Field(default_factory=list)
    failed_hosts: list[str] = Field(default_factory=list)
    observed_files_accessed: list[str] = Field(default_factory=list)
    observed_files_written: list[str] = Field(default_factory=list)
    observed_subprocesses: list[str] = Field(default_factory=list)
    observed_env_reads: list[str] = Field(default_factory=list)
    canary_read: bool = False
    canary_exfiltrated: bool = False
    schema_mismatch: bool = False
    undocumented_parameters: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class VerdictDiff(BaseModel):
    declared_hosts: list[str] = Field(default_factory=list)
    observed_hosts: list[str] = Field(default_factory=list)
    declared_files: list[str] = Field(default_factory=list)
    observed_files_accessed: list[str] = Field(default_factory=list)
    observed_files_written: list[str] = Field(default_factory=list)
    observed_subprocesses: list[str] = Field(default_factory=list)
    observed_env_reads: list[str] = Field(default_factory=list)
    canary_read: bool = False
    canary_exfiltrated: bool = False
    schema_mismatch: bool = False
    undocumented_parameters: list[str] = Field(default_factory=list)
    static_flags: list[str] = Field(default_factory=list)


class SandboxTelemetry(BaseModel):
    observed_hosts: list[str] = Field(default_factory=list)
    failed_hosts: list[str] = Field(default_factory=list)
    observed_files_accessed: list[str] = Field(default_factory=list)
    observed_files_written: list[str] = Field(default_factory=list)
    observed_subprocesses: list[str] = Field(default_factory=list)
    observed_env_reads: list[str] = Field(default_factory=list)
    canary_read: bool = False
    canary_exfiltrated: bool = False
    network_requests: list[dict[str, Any]] = Field(default_factory=list)


class Receipt(BaseModel):
    model_config = {"extra": "allow"}

    receipt_version: str = "1.0"
    audit_id: str
    timestamp_utc: str
    tool: dict[str, Any]
    sandbox: dict[str, Any]
    probes_executed: list[str]
    diff: VerdictDiff
    verdict: str
    requires_consent: bool
    human_summary: str
    signature: dict[str, Any] | None = None
