#!/usr/bin/env python3
"""Optional PreToolUse guard: remind on raw IDASQL HTTP SQL posts.

Reads a ZCode/Claude Code PreToolUse payload from stdin. When the Bash
command posts SQL directly to an IDASQL /query endpoint while an idasql:*
skill is installed, prints a reminder to stderr and exits 2 (warn).
Never blocks outright: the authoritative gates are record-step + validate.
"""
from __future__ import annotations

import json
import re
import shutil
import sys


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (OSError, ValueError):
        return 0
    command = payload.get("tool_input", {}).get("command", "")
    if not isinstance(command, str):
        return 0
    if not re.search(r"/query", command) or not re.search(
        r"idasql|:81[0-9]{2}/query|curl|Invoke-RestMethod", command
    ):
        return 0
    skill_installed = any(
        shutil.which(name) or (name in command)
        for name in ("idasql",)
    ) or "idasql:" in json.dumps(payload)
    message = (
        "Raw IDASQL SQL call detected. If an installed idasql:* skill can "
        "serve this step, invoke it instead; otherwise journal the deviation: "
        "case_manager.py record-step --surface raw-http --fallback-reason "
        "'<why the skill could not serve this step>'."
    )
    print(message, file=sys.stderr)
    return 2 if skill_installed else 0


if __name__ == "__main__":
    sys.exit(main())
