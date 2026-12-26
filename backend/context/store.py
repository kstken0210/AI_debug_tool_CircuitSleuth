"""[B05] Thread-safe Project Memory Store (isolated from Prompt templates & Datasheet KB).

- ID: B05 | Job: Persist per-project Layer 1->2->3 progressive state safely with disk-first atomicity and locked read-modify-write
- Depends on: B04 (schemas)
- Test: pytest tests/test_api.py -v
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, Callable
import uuid

HKT = timezone(timedelta(hours=8))
PROJECT_ID_RE = re.compile(r"\Aproj_[a-f0-9]{8,16}\Z")
MAX_PROJECTS = 200


def now_hkt_str() -> str:
    return datetime.now(HKT).strftime("%Y-%m-%d %H:%M:%S+08:00")


def _deep_copy_json(obj: Any) -> Any:
    return json.loads(json.dumps(obj, ensure_ascii=False, allow_nan=False))


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(raw)
        os.replace(str(tmp_path), str(path))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


class ProjectStore:
    """Thread-safe bounded Project Memory store with disk-first atomic persistence."""

    def __init__(self, state_file: Path | None = None) -> None:
        self._lock = threading.RLock()
        self._state_file = Path(state_file) if state_file is not None else None
        self._projects: OrderedDict[str, dict[str, Any]] = OrderedDict()
        if self._state_file is not None and self._state_file.is_file():
            self._load_disk()

    def _load_disk(self) -> None:
        if self._state_file is None:
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for pid, rec in raw.items():
                    if isinstance(pid, str) and PROJECT_ID_RE.fullmatch(pid) and isinstance(rec, dict):
                        self._projects[pid] = rec
        except (OSError, json.JSONDecodeError):
            self._projects.clear()

    def _commit_state(self, next_projects: OrderedDict[str, dict[str, Any]]) -> None:
        """Persist candidate state to disk FIRST so disk errors never leave memory diverged."""
        if self._state_file is not None:
            _atomic_write_json(self._state_file, dict(next_projects))
        self._projects = next_projects

    def create(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            pid = f"proj_{uuid.uuid4().hex[:10]}"
            stored = _deep_copy_json(record)
            stored["project_id"] = pid
            stored["created_at"] = now_hkt_str()
            stored["updated_at"] = stored["created_at"]

            candidate: OrderedDict[str, dict[str, Any]] = OrderedDict(self._projects)
            candidate[pid] = stored
            while len(candidate) > MAX_PROJECTS:
                candidate.popitem(last=False)
            self._commit_state(candidate)
            return _deep_copy_json(stored)

    def get(self, project_id: str) -> dict[str, Any]:
        if not isinstance(project_id, str) or not PROJECT_ID_RE.fullmatch(project_id):
            raise KeyError("Invalid project_id format")
        with self._lock:
            if project_id not in self._projects:
                raise KeyError(f"Project '{project_id}' not found")
            return _deep_copy_json(self._projects[project_id])

    def mutate(
        self,
        project_id: str,
        mutator: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        """Atomically read, transform, persist to disk, and commit under lock (prevents lost updates)."""
        if not isinstance(project_id, str) or not PROJECT_ID_RE.fullmatch(project_id):
            raise KeyError("Invalid project_id format")
        with self._lock:
            if project_id not in self._projects:
                raise KeyError(f"Project '{project_id}' not found")
            snapshot = _deep_copy_json(self._projects[project_id])
            updated = _deep_copy_json(mutator(snapshot))
            updated["project_id"] = project_id
            updated["updated_at"] = now_hkt_str()

            candidate: OrderedDict[str, dict[str, Any]] = OrderedDict(self._projects)
            candidate[project_id] = updated
            candidate.move_to_end(project_id)
            self._commit_state(candidate)
            return _deep_copy_json(updated)

    def update(self, project_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(cur: dict[str, Any]) -> dict[str, Any]:
            cur.update(patch)
            return cur

        return self.mutate(project_id, _apply)
