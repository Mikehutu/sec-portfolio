"""Fixture: an AI-generated module using dangerous call constructs.

This file is inert test data. It is only ever handed to ``ast.parse``; nothing in
the test suite imports or executes it.
"""

import subprocess


def run(user_input: str) -> None:
    eval(user_input)  # deliberate: the auditor must flag this
    subprocess.run(user_input, shell=True)  # deliberate: the auditor must flag this
