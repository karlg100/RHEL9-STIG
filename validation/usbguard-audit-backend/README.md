# Standalone USBGuard audit-backend regression fixtures

These tests execute the actual selected RHEL8, RHEL9 and RHEL10 Ansible rule tasks, preserving their rule/category guards, with real RPM package facts and real file modules. The service manager is a controlled adapter. Its PID1 process name exists only to exercise older Ansible discovery. This fixture does not run systemd or USBGuard and cannot establish native daemon, kernel, USB hardware or whole-role acceptance.

The original upstream task snapshots in `baselines/` include their exact source revisions and preserve the upstream MIT license. Production fixes contain only the rule task changes; this standalone artifact is published separately.

Use disposable containers only: the suite rewrites the daemon configuration, substitutes systemctl, and actually removes the USBGuard RPM near the end. Use a new container for each role/run. The source is read-only, hashed at extraction, and checked for changes at completion. Copy the three candidate repositories under a local `roles/` directory named `RHEL8-STIG`, `RHEL9-STIG`, and `RHEL10-STIG`.

```sh
docker build -t usbguard-audit-fixture .
mkdir -p results
docker run -d --name usbguard-audit-test \
  --mount type=bind,src="$PWD/roles",dst=/roles,readonly \
  --mount type=bind,src="$PWD/results",dst=/results \
  usbguard-audit-fixture
docker exec usbguard-audit-test /opt/ansible/bin/python /tests/run_selected.py \
  --version 9 --repo /roles/RHEL9-STIG \
  --baseline /tests/baselines/rhel9.json --out /results/rhel9
docker stop usbguard-audit-test
docker rm usbguard-audit-test
```

Repeat with versions 8 and 10 in fresh containers. For an EL10/core 2.16 fixture, build with `--build-arg BASE_IMAGE=almalinux:10 --build-arg PYTHON_PACKAGES="python3 python3-pip" --build-arg PYTHON=python3 --build-arg CORE_VERSION=2.16.19`. For an EL8 target-Python check, use AlmaLinux8 with Python3.11/controller-core2.16 and pass `--managed-python /usr/libexec/platform-python`; this is separate from native EL8 daemon acceptance.

Cases cover original missing activation or unintended startup; running/stopped/masked/racing state; canonical scanner spelling; exact native ASCII whitespace and Unicode distinctions; comments and duplicates; LF/CRLF/no-final-newline preservation; literal template-like comments; empty service discovery with and without stale cached facts; symlinks and mode; missing package/configuration; check mode; native rule/category/feature guards; activation failure, original-file rollback, and operator-assisted retry. Real package removal is checked through refreshed RPM facts. The test fixture intentionally supports only the service operations used by these tasks.

No safe USBGuard configuration-only CLI exists. The fix reports failed activation and restores the original file, but does not start a daemon left failed after a restart error. A file already semantically set to LinuxAudit does not trigger activation solely for formatting; runtime-only drift remains outside change-triggered enforcement.

Machine-readable results identify exact tested source hashes. Separate native VM tests, when referenced in an issue, must be described independently of these fixture results.

Final focused matrix: **232/232 passed** across all three rules on AlmaLinux9/core2.19.5, RHEL8's task on AlmaLinux8/core2.16.19 with managed Python3.6.8, and RHEL10's task on AlmaLinux10/core2.16.19. See `results/summary.json` and `results/environments.json` for exact source hashes and packages. This matrix uses the documented service adapter throughout.

Native selected-task validation is documented separately in [NATIVE-VALIDATION.md](NATIVE-VALIDATION.md) and `native-results.json`: 40/40 cases on the isolated AlmaLinux9 VM, covering both providers and representative RHEL8/10 task execution on that same guest. Those results use real systemd/USBGuard/Linux Audit, not the fixture adapter, and state their full-host and scanner limits.

Signed production fix revisions:

- RHEL8: `63ad1e41bfbd1ec67517d4acfcfb7abf9b98c9c1` (task SHA256 `bb503e1ca5390c409c1f8f717ab834725d7479fcadcededc103714bf8eae0cf6`).
- RHEL9: `a416ee93eb965fa145d3cf5eff153f383fbacad6` (task SHA256 `5b363ae80de778117099064b3045f46a3b8a677b7c280e9c5ba6eedd8efcd985`).
- RHEL10: `da423fd425e54edd9b415b0f6fc1d19164944cb9` (task SHA256 `129720297a67df08baff36968ad6b2dfa426140a0f551a5f52f96d323459ff9b`).
