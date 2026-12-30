"""State of the gateway kept on disk across restarts."""

import json
import os
from typing import Any

VERSION = 1


class StateStore:
    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)
        self.data: dict[str, Any] = {"version": VERSION, "nodes": {}}
        if os.path.exists(self.path):
            with open(self.path) as f:
                d = json.load(f)
            if d.get("version") != VERSION or not isinstance(d.get("nodes"), dict):
                raise ValueError(f"{self.path}: unsupported state file")
            self.data = d

    def node(self, name: str) -> dict[str, Any] | None:
        """saved entry of a node (dict with 'up' and 'down') or None"""
        return self.data["nodes"].get(name)

    def save(self, name: str, entry: dict[str, Any]) -> None:
        """durably replace the entry of one node (raises OSError on failure)"""
        data: dict[str, Any] = {"version": VERSION, "nodes": dict(self.data["nodes"])}
        data["nodes"][name] = entry
        d = os.path.dirname(self.path)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        fd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.data = data
