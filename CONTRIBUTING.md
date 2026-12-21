# Contributing to `cyber-cli-base`

Contributions are welcome! Here is how to jump in:

1. Fork the repository and create a new branch.
2. Make focused changes to the scripts (`pwcheck.py`, `ssh_log_audit.py`, `cidr_scope.py`) or add new zero-dependency security utilities.
3. Test your changes locally with Python 3 (for example, `python3 pwcheck.py generate -l 16`).
4. Open a Pull Request with a clear summary of what changed and why.

## Good First Ideas
- Add IPv6 matching support to `ssh_log_audit.py`
- Add `--json` output support to `cidr_scope.py`
- Add unit tests (`unittest`) for CLI argument parsing and edge cases
