"""Device-free source inspection.

This package detects hardcoded secrets and runs a bundled Semgrep mobile rule
pack, including source-to-sink taint rules. Reports go through the static
report pipeline. Matched secrets are masked and are not transmitted.
"""

from maya.whitebox.scan import run_whitebox_scan

__all__ = ["run_whitebox_scan"]
