# Copyright 2026 Erwin R. Pasia (erwin@suosm.com) | SU.OSM Systems (suosm.com)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Merge ZTF-Claw's 5 isolated OpenClaw agents into ~/.openclaw/openclaw.json."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from typing import Any

ZTF_AGENT_ROLES = ("coordinator", "triager", "builder", "verifier", "gatekeeper")


def _deep_merge(target: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = dict(target)
    for key, val in patch.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def _resolve_placeholders(obj: Any, ztf_root: Path, home_dir: Path) -> Any:
    if isinstance(obj, str):
        return obj.replace("__ZTF_ROOT__", str(ztf_root)).replace("__HOME__", str(home_dir))
    if isinstance(obj, list):
        return [_resolve_placeholders(item, ztf_root, home_dir) for item in obj]
    if isinstance(obj, dict):
        return {k: _resolve_placeholders(v, ztf_root, home_dir) for k, v in obj.items()}
    return obj


def validate_distinct_agent_dirs(config: dict[str, Any]) -> None:
    """Enforce OpenClaw invariant: every agent entry must own a unique workspace and agentDir."""
    entries = config.get("agents", {}).get("entries", {})
    seen_agent_dirs: dict[str, str] = {}
    seen_workspaces: dict[str, str] = {}
    for agent_id, spec in entries.items():
        if not isinstance(spec, dict):
            continue
        agent_dir = str(spec.get("agentDir", "")).strip()
        workspace = str(spec.get("workspace", "")).strip()
        if not agent_dir or not workspace:
            raise ValueError(f"Agent {agent_id!r} must define both agentDir and workspace")
        if agent_dir in seen_agent_dirs:
            raise ValueError(
                f"Duplicate agentDir {agent_dir!r} shared by {seen_agent_dirs[agent_dir]} and {agent_id}"
            )
        if workspace in seen_workspaces:
            raise ValueError(
                f"Duplicate workspace {workspace!r} shared by {seen_workspaces[workspace]} and {agent_id}"
            )
        seen_agent_dirs[agent_dir] = agent_id
        seen_workspaces[workspace] = agent_id


def apply_patch(
    config_path: Path,
    patch_path: Path,
    ztf_root: Path,
    home_dir: Path,
    dry_run: bool = False,
    model_override: str | None = None,
) -> dict[str, Any]:
    """Load, validate, and apply agents.patch.json to openclaw.json with timestamped backup."""
    raw_patch = json.loads(patch_path.read_text(encoding="utf-8"))
    resolved_patch = _resolve_placeholders(raw_patch, ztf_root=ztf_root, home_dir=home_dir)

    existing: dict[str, Any] = {}
    if config_path.exists():
        existing = json.loads(config_path.read_text(encoding="utf-8"))

    merged = _deep_merge(existing, resolved_patch)
    entries = merged.get("agents", {}).get("entries", {})
    for role, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        entry.pop("contextTokens", None)
        entry.pop("default", None)
        if role in ZTF_AGENT_ROLES:
            entry.pop("tools", None)
            if model_override:
                entry["model"] = model_override

    validate_distinct_agent_dirs(merged)

    if not dry_run:
        for spec in entries.values():
            if isinstance(spec, dict):
                Path(spec["workspace"]).mkdir(parents=True, exist_ok=True)
                Path(spec["agentDir"]).mkdir(parents=True, exist_ok=True)

        config_path.parent.mkdir(parents=True, exist_ok=True)
        if config_path.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = config_path.with_name(f"{config_path.name}.bak.{stamp}")
            shutil.copy2(config_path, backup)

        tmp_path = config_path.with_name(f".{config_path.name}.tmp")
        tmp_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
        tmp_path.replace(config_path)

    return merged


def main() -> int:
    ztf_root = Path(__file__).resolve().parents[1]
    default_home = Path.home()
    parser = argparse.ArgumentParser(description="Merge ZTF-Claw 5-agent roster into openclaw.json")
    parser.add_argument("--config", default=str(default_home / ".openclaw" / "openclaw.json"))
    parser.add_argument("--patch", default=str(Path(__file__).resolve().parent / "agents.patch.json"))
    parser.add_argument("--model-override", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    merged = apply_patch(
        config_path=Path(args.config).expanduser(),
        patch_path=Path(args.patch).resolve(),
        ztf_root=ztf_root,
        home_dir=default_home,
        dry_run=args.dry_run,
        model_override=args.model_override,
    )
    agent_names = sorted(merged.get("agents", {}).get("entries", {}).keys())
    print(f"Configured OpenClaw ZTF agents ({'dry-run' if args.dry_run else 'applied'}): {', '.join(agent_names)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
