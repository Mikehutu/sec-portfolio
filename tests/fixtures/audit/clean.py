"""Fixture: an AI-generated module that only uses stdlib and a declared package."""

from __future__ import annotations

import json
from pathlib import Path

import pydantic


class Summary(pydantic.BaseModel):
    keys: list[str]
    cwd: str


def summarise(payload: dict[str, int]) -> str:
    summary = Summary(keys=sorted(payload), cwd=str(Path.cwd()))
    return json.dumps(summary.model_dump())
