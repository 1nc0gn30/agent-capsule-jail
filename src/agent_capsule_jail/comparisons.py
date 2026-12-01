"""A/B Run Comparator for sandboxed capsule executions.

Pure diff engine comparing two capsule run records (as produced by
``CapsuleResult.to_dict()``): exit/status equality, resource deltas,
stdout line diffs, and filesystem-delta set differences.

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform.
100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import difflib
from typing import Any, Dict, List

_DIFF_CAP = 12


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _lines(text: Any) -> List[str]:
    if not isinstance(text, str):
        return []
    return text.splitlines()


def _fs_paths(bucket: Any) -> List[str]:
    if not isinstance(bucket, list):
        return []
    out = []
    for item in bucket:
        if isinstance(item, dict) and item.get("path"):
            out.append(str(item["path"]))
        elif isinstance(item, str):
            out.append(item)
    return sorted(set(out))


def compare_runs(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Compare run ``a`` (baseline) against run ``b`` (candidate).

    Both inputs are plain dicts; missing keys degrade to neutral
    defaults instead of raising. stdout uses difflib unified diff
    capped at ``_DIFF_CAP`` lines so output stays bounded.
    """
    a = a if isinstance(a, dict) else {}
    b = b if isinstance(b, dict) else {}
    a_out, b_out = _lines(a.get("stdout")), _lines(b.get("stdout"))
    full = list(difflib.unified_diff(a_out, b_out, lineterm="", n=3))
    added = sum(1 for ln in full if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in full if ln.startswith("-") and not ln.startswith("---"))
    diff = full[:_DIFF_CAP]
    a_fs = a.get("fs_diff") if isinstance(a.get("fs_diff"), dict) else {}
    b_fs = b.get("fs_diff") if isinstance(b.get("fs_diff"), dict) else {}
    fs: Dict[str, List[str]] = {}
    for key in ("created", "modified", "deleted"):
        before, after = set(_fs_paths(a_fs.get(key))), set(_fs_paths(b_fs.get(key)))
        fs["only_in_baseline_" + key] = sorted(before - after)
        fs["only_in_candidate_" + key] = sorted(after - before)
    cpu_a = _num(a.get("cpu_time_user_s")) + _num(a.get("cpu_time_sys_s"))
    cpu_b = _num(b.get("cpu_time_user_s")) + _num(b.get("cpu_time_sys_s"))
    return {
        "baseline_id": a.get("capsule_id"),
        "candidate_id": b.get("capsule_id"),
        "same_exit_code": a.get("exit_code") == b.get("exit_code"),
        "same_status": a.get("status") == b.get("status"),
        "exit_code": [a.get("exit_code"), b.get("exit_code")],
        "status": [a.get("status"), b.get("status")],
        "duration_delta_ms": _num(b.get("duration_ms")) - _num(a.get("duration_ms")),
        "cpu_delta_s": cpu_b - cpu_a,
        "rss_delta_kb": _num(b.get("max_rss_kb")) - _num(a.get("max_rss_kb")),
        "stdout_added": added,
        "stdout_removed": removed,
        "stdout_diff": diff,
        "fs": fs,
    }
