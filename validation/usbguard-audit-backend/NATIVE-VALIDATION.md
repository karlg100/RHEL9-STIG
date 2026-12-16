# Native USBGuard audit-backend validation

The accompanying `native-results.json` is a sanitized derivative of selected-rule tests executed with real Ansible modules, systemd, USBGuard and Linux Audit in an isolated AlmaLinux 9.9 aarch64 virtual machine. It contains no inventory, credentials, raw host logs or scanner input. Its recorded playbook hashes bind each result to the exact executed selected tasks; every candidate task is compared with the final proposed source before this summary is produced.

The controller used Ansible-core 2.19.4 and Python 3.13. The guest used kernel 5.14.0-741.27.1.el9_9.aarch64, USBGuard 1.1.4-2.el9, audit 3.1.5-9.el9, systemd 252-79.el9_9.1.alma.1, Python 3.9.25, and SELinux Enforcing. USB events came from an emulated xHCI controller and an emulated USB keyboard, with no physical USB passthrough. Audit remained enabled in this guest's separate kernel.

## Reproduction method

Use a disposable VM with USBGuard and auditd installed. Preserve its vendor daemon configuration. For each scenario, restore that configuration, set `AuditBackend=FileAudit`, and establish the required unit state. The test-only device policy allowed the VM's emulated devices. This policy is a fixture and is not part of any proposed remediation.

1. Start USBGuard from the valid FileAudit configuration and record `systemctl show usbguard.service` properties MainPID, ActiveState and UnitFileState.
2. Execute the actual selected Ansible rule with its selection variables enabled. The standalone provider harnesses document how to extract those exact tasks. No service module or command is replaced in the native VM run.
3. Read the resulting configuration and the same service properties. Attach one emulated USB keyboard through the VM monitor, then remove it after observing the event.
4. Compare new `USER_DEVICE` records in `/var/log/audit/audit.log` with growth of `/var/log/usbguard/usbguard-audit.log`. The records are tied to the emulated USB keyboard in private evidence. `ausearch -ts recent -m USER_DEVICE` can also display them.
5. Repeat with the corrected tasks, then rerun them unchanged. The corrected backend must produce Linux Audit events; the unchanged rerun must report zero changes and keep the daemon PID.

The extended scenarios cover enabled/disabled running units, enabled/disabled stopped units, stopped and already-running masked units, check mode, canonical and noncanonical valid settings, extended ASCII duplicate declarations, missing configuration, and stopped-service symlink file preservation.

To exercise failure handling, an isolated guest-only service drop-in replaces ExecStart with `/bin/false` and sets Restart=no after the original daemon is running. Remediation must fail, restore the exact original configuration and leave the failed service for operator recovery. Remove the injected drop-in, reload systemd, reset the failed state, manually start the restored service, and retry remediation. The retry must activate LinuxAudit. This is an intentional failure test, not a production service change.

## Scope and limits

Native acceptance is for selected RHEL9 tasks on AlmaLinux 9, plus representative RHEL8 and RHEL10 task executions on that same guest. It is not full-role execution, native EL8/EL10 kernel acceptance, physical-device enforcement, reboot acceptance, or a complete benchmark scan. Separate provider fixtures cover native role-selection guards and target-version compatibility and explicitly identify their controlled service adapters.

Existing scanners require canonical formatting more narrowly than USBGuard's parser. An independent actual OpenSCAP 1.3.16 evaluation of the generated selected OVAL check accepted canonical LF and no-final-newline settings, and rejected a CRLF target line and several spaced forms. The fix canonicalizes only the managed declaration and does not restart for a semantically equivalent formatting change. The original Evaluate-STIG engine was unavailable; its exact executable behavior was not tested.

File-layer symlink tests preserve the link, resolved target ownership/mode and SELinux label with the service stopped. The native VM's baseline daemon could not access the symlink fixture with the installed service restrictions and SELinux enforcing, even after restoring the original FileAudit content. The denying layer was not established. Therefore these results do not claim running-daemon acceptance of every symlink layout. No security checks or SELinux policy were weakened.

USBGuard exposes no safe configuration-only validation command and no backend query through its supported IPC parameter interface. An already-canonical file cannot establish that an old running daemon has adopted it. Runtime-only drift left by earlier remediation remains outside change-triggered activation and needs an operator-approved restart of the already-running service. Restart failure is reported and the configuration is rolled back; automatic recovery never starts a stopped or failed service.
