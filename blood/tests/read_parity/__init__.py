"""Offline reference comparison suite for read commands.

Importing this package never modifies the auth parity package.  The shared
sandbox and synthetic HTTPS listener come from ``auth_parity.harness`` so both
suites use the exact same isolation and cookie-sealing setup.

This first stage is reference-only: ``run_reference.py`` executes the real
Python reference CLI against synthetic local HTTPS inputs.  Native acceptance
requires a wired fixture binary and the shared assertions in this package.
"""
