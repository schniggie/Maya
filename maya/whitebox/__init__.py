"""Device-free source inspection.

This package detects hardcoded secrets in source and writes them through the
static report pipeline. It does not transmit matched values.
"""

from maya.whitebox.scan import run_whitebox_scan

__all__ = ["run_whitebox_scan"]
