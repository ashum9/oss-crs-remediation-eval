# SPDX-License-Identifier: MIT
"""Deterministic SARIF 2.1.0 builder aligned with OSS-CRS Issue #310 (`bug-candidate`)."""

from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any


def build_issue_310_sarif(args: dict[str, Any]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document compatible with OSS-CRS Issue #310 (`bug-candidate`)."""
    rule_id = str(args["rule_id"])
    file_uri = str(args["file_uri"])
    start_line = int(args["start_line"])
    repo_uri = str(args.get("repository_uri", ""))
    rev_id = str(args.get("revision_id", ""))
    fn_name = str(args.get("function_name", ""))
    line_snippet = str(args.get("line_snippet", "")).strip()

    # Deterministic correlationGuid (Issue #310 equivalence class across versions)
    corr_seed = f"{repo_uri}:{rule_id}:{file_uri}:{fn_name}"
    correlation_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, corr_seed))
    detection_seed = args.get("detection_seed")
    if detection_seed is None:
        instance_seed = f"{corr_seed}:{rev_id}:{start_line}:{time.time_ns()}"
    else:
        instance_seed = f"{corr_seed}:{rev_id}:{start_line}:{detection_seed}"
    instance_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, instance_seed))
    # Line-number-independent fingerprint (prefers normalized line content if provided)
    fp_seed = f"{file_uri}:{fn_name}:{line_snippet}" if line_snippet else f"{file_uri}:{fn_name}"
    fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "oss-crs-verify-mcp",
                        "version": "0.2.0",
                        "rules": [{"id": rule_id}],
                    }
                },
                "originalUriBaseIds": {
                    "TARGET_SOURCE": {
                        "uri": repo_uri if repo_uri else ".",
                        "description": {"text": "Root of target source tree"},
                    }
                },
                "versionControlProvenance": (
                    [{"repositoryUri": repo_uri, "revisionId": rev_id}]
                    if repo_uri or rev_id
                    else []
                ),
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": str(args.get("severity", "error")),
                        "message": {"text": str(args["message"])},
                        "correlationGuid": correlation_guid,
                        "guid": instance_guid,
                        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": file_uri,
                                        "uriBaseId": "TARGET_SOURCE",
                                    },
                                    "region": {"startLine": start_line, "startColumn": 1},
                                },
                                "logicalLocations": (
                                    [{"kind": "function", "name": fn_name}] if fn_name else []
                                ),
                            }
                        ],
                        "properties": dict(args.get("properties") or {}),
                    }
                ],
            }
        ],
    }
