"""Offline auth parity harness for the Lighthouse CLI rewrite.

This package runs the real Python reference CLI and, when a native fixture
binary is available, the real native fixture CLI against the same synthetic
inputs.  It never contacts real accounts, real Microsoft/D2L endpoints or a
real browser.  Tests are Python only under ``blood/``; the production Python
package is not modified.
"""
