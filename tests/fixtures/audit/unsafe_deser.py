"""Fixture: unsafe deserialisation and unsafe YAML loading.

This file is inert test data. It is only ever handed to ``ast.parse``; nothing in
the test suite imports or executes it.
"""

import pickle

import yaml


def load(data: bytes, stream) -> None:
    pickle.loads(data)  # deliberate: the auditor must flag this
    yaml.load(stream)  # deliberate: no SafeLoader, the auditor must flag this
