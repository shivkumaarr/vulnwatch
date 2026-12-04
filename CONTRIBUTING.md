# Contributing to VulnWatch

Thanks for helping improve VulnWatch.

## Ways to contribute
- **New signatures**: add a vulnerable product/version range or pattern to the `builtin[]` table in `src/vulnwatch.c`. Include the CVE ID, CVSS score, a short description, a remediation, and the ExploitDB ID only if you have verified it (otherwise use `0`).
- **Bug reports**: include the log line that was missed or wrongly flagged (remove sensitive data), the command line you used, and your OS.
- **Features**: see the Roadmap in the README and open an issue first for larger changes.

## Development
```bash
make          # build with -Wall -Wextra, must stay warning-free
make test     # all tests must pass
```
Add a test case to `tests/run_tests.sh` for every new signature: one line that must be detected and, where relevant, a patched version that must **not** be flagged.

## Code style
- C99 + POSIX, no external dependencies.
- Keep the program a single translation unit unless there is a strong reason to split it.
- Never pass log content to a shell. The only `popen()` call uses a strictly validated CVE ID.

## Pull requests
1. Fork and create a topic branch.
2. Keep commits small with clear messages (`feat: add Struts S2-045 signature`).
3. Make sure `make test` passes, then open the PR describing what changed and why.

By contributing you agree that your work is released under the MIT License.
