"""Synthetic-only k-anonymity credential exposure monitor (notification-only)."""

from .matcher import (
    CorpusRecord,
    ExposureMatch,
    ExposureReport,
    IamKey,
    NonSyntheticCorpus,
    hash_secret,
    load_corpus,
    match,
)
from .report import render

__all__ = [
    "CorpusRecord",
    "ExposureMatch",
    "ExposureReport",
    "IamKey",
    "NonSyntheticCorpus",
    "hash_secret",
    "load_corpus",
    "match",
    "render",
]
