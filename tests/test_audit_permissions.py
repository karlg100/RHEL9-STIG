"""Run the audit permission tasks/handlers against temporary files.

Requires pytest, PyYAML, Jinja2 and ansible-core. Set AUGENRULES_PATH to an
installed or downloaded augenrules shell script (tested with audit 3.1.5).
The real generator is redirected to the fixture, never called with --load,
and its auditctl executable accepts only the read-only -s request. Audit
service operations are replaced with generator invocations and an event log.
No privileges, host service changes, or kernel audit access are required.
"""

import copy
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys

import jinja2
import pytest
import yaml


ROLE = Path(__file__).resolve().parents[1]
FINAL_HANDLERS = {
    "Check generated audit rules permissions",
    "Restrict generated audit rules permissions",
}


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture(scope="module")
def augenrules_source():
    path = os.environ.get("AUGENRULES_PATH") or shutil.which("augenrules")
    if not path:
        pytest.skip("Set AUGENRULES_PATH to the real augenrules shell script")
    source = Path(path).read_text()
    # Refuse unfamiliar layouts rather than accidentally using host audit paths.
    assert "DestinationFile=/etc/audit/audit.rules" in source
    assert "SourceRulesDir=/etc/audit/rules.d" in source
    assert "chmod 0640 ${DestinationFile}" in source
    return source


class AuditFixture:
    def __init__(self, root, generator_source):
        assert not any(char.isspace() for char in str(root))
        self.root = root
        self.audit = root / "audit"
        self.rules = self.audit / "audit.rules"
        self.fragment = self.audit / "rules.d/audit.rules"
        self.conf = self.audit / "auditd.conf"
        self.fragment.parent.mkdir(parents=True)
        self.events_path = root / "events.jsonl"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.status = root / "kernel-status"
        self.status.write_text("1\n")
        auditctl = self.bin / "auditctl"
        auditctl.write_text(
            '#!/bin/sh\n[ "$#" -eq 1 ] && [ "$1" = "-s" ] || exit 97\n'
            f'printf "enabled %s\\n" "$(cat {shlex.quote(str(self.status))})"\n'
        )
        auditctl.chmod(0o700)
        generator = generator_source.replace("/etc/audit", str(self.audit))
        generator = generator.replace("/sbin/auditctl", str(auditctl))
        generator = generator.replace("/usr/sbin/restorecon", str(root / "unused-restorecon"))
        assert "/etc/audit" not in generator
        self.generator = root / "augenrules"
        self.generator.write_text(generator)
        self.helper = root / "service_fixture.py"
        self.helper.write_text('''import json, os, stat, subprocess, sys
from pathlib import Path
root = Path(__file__).resolve().parent
path = root / "audit/audit.rules"
def file_mode():
    return stat.S_IMODE(path.stat().st_mode) if path.exists() else None
before = file_mode()
operation = sys.argv[1]
if operation == "reboot":
    (root / "kernel-status").write_text("1\\n")
if operation in ("reload", "restart", "reboot"):
    env = dict(os.environ, PATH=str(root / "bin") + os.pathsep + "/usr/bin:/bin")
    subprocess.run(["/bin/sh", str(root / "augenrules")], env=env, check=True)
elif operation != "start":
    raise SystemExit(97)
with (root / "events.jsonl").open("a") as stream:
    stream.write(json.dumps({"operation": operation, "before": before, "after": file_mode()}) + "\\n")
''')
        self.template = (ROLE / "templates/etc/audit/rules.d/audit.rules.j2").read_text()
        self.template_path = root / "audit.rules.j2"
        self.template_path.write_text(self.template)
        self.variables = {name: False for name in set(re.findall(r"rhel_09_\d+", self.template))}
        self.variables.update({
            "file_managed_by_ansible": "# Audit permission test fixture",
            "rhel9stig_sshd_required": False,
            "rhel_09_653110": True,
            "rhel_09_654265": True,
            "rhel9stig_auditd_required": True,
            "rhel9stig_cat2": True,
            "system_is_container": False,
            "change_requires_reboot": False,
            "skip_reboot": True,
            "warn_count": 0,
            "warn_control_list": "",
            "ansible_python_interpreter": shlex.quote(sys.executable),
        })
        self.control = next(
            task for task in yaml.safe_load((ROLE / "tasks/Cat2/RHEL-09-653xxx.yml").read_text())
            if "RHEL-09-653110" in task.get("tags", [])
        )
        all_handlers = yaml.safe_load((ROLE / "handlers/main.yml").read_text())
        first = next(i for i, task in enumerate(all_handlers)
                     if task.get("name") == "Auditd uid immutable check")
        self.handlers = all_handlers[first:]
        self.template_tasks = yaml.safe_load((ROLE / "tasks/auditd.yml").read_text())
        main = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
        self.flush = next(task for task in main if task.get("name") == "Flush handlers")
        self.reboot = next(task for task in main if task.get("name") ==
                           "Reboot system if changes require it and not skipped")
        self.post_reboot = next(task for task in main if task.get("name") ==
                                "POST | RHEL-09-653110 | Restrict audit rules generated during reboot")
        assert main.index(self.flush) < main.index(self.reboot) < main.index(self.post_reboot)
        assert main.index(self.post_reboot) < next(
            i for i, task in enumerate(main) if task.get("name") == "Run post remediation audit")
        self.conf.write_text("write_logs = yes\n")
        self.conf.chmod(0o600)
        self.reset("normal")

    def reset(self, path, initial_mode=0o600, compliant_fragment=False):
        self.variables["rhel_09_654270"] = path == "loginuid"
        self.variables["rhel_09_654275"] = path == "immutable"
        if compliant_fragment:
            content = jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(
                self.template).render(self.variables)
            # Ansible's template action preserves the source's final newline.
            self.fragment.write_text(content + "\n")
        else:
            content = "-f 1\n"
            if path == "loginuid":
                content += "--loginuid-immutable\n"
            self.fragment.write_text(content)
        self.fragment.chmod(0o600)
        self.generate()
        self.rules.chmod(initial_mode)
        self.events_path.unlink(missing_ok=True)

    def generate(self):
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + "/usr/bin:/bin")
        result = subprocess.run(["/bin/sh", str(self.generator)], env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        assert result.returncode == 0, result.stdout
        return result.stdout

    def events(self):
        if not self.events_path.exists():
            return []
        return [json.loads(line) for line in self.events_path.read_text().splitlines()]

    def run(self, *, control=True, template=True, notify=None, check=False,
            finalization=True, expected_reboot=False, after_reboot=True):
        tasks = [copy.deepcopy(self.control)] if control else []
        if template:
            for task in copy.deepcopy(self.template_tasks):
                # This guard belongs to the auditd.yml import in tasks/main.yml.
                task["when"] = "rhel9stig_auditd_required"
                args = task["ansible.builtin.template"]
                assert args["src"] == "etc/audit/rules.d/audit.rules.j2"
                args["src"] = str(self.template_path)
                # Keep unprivileged fixtures owned by the invoking test account.
                args["owner"] = str(os.getuid())
                args["group"] = str(os.getgid())
                tasks.append(task)
        if notify:
            tasks.append({"name": "Request fixture audit handlers",
                          "ansible.builtin.debug": {"msg": "Run audit handlers"},
                          "changed_when": True, "notify": notify})
        tasks.append(copy.deepcopy(self.flush))
        reboot = copy.deepcopy(self.reboot)
        for task in reboot["block"]:
            if "ansible.builtin.reboot" in task:
                del task["ansible.builtin.reboot"]
                task["ansible.builtin.command"] = {
                    "argv": [sys.executable, str(self.helper), "reboot"]}
            if "ansible.builtin.import_tasks" in task:
                task["ansible.builtin.import_tasks"]["file"] = str(ROLE / "tasks/warning_facts.yml")
        tasks.append(reboot)
        if after_reboot:
            tasks.append(copy.deepcopy(self.post_reboot))
        tasks += [{"name": "Check preserved reboot decision",
                   "ansible.builtin.assert": {"that": [
                       "change_requires_reboot == " + ("true" if expected_reboot else "false")]}}]
        handlers = copy.deepcopy(self.handlers)
        if not finalization:
            handlers = [task for task in handlers if task["name"] not in FINAL_HANDLERS]
        for task in handlers:
            name = task["name"]
            if name in ("Reload auditd rules", "Restart_auditd"):
                expected = "augenrules --load" if name == "Reload auditd rules" else "service auditd restart"
                assert task["ansible.builtin.command"] == expected
                task["ansible.builtin.command"] = {"argv": [
                    sys.executable, str(self.helper),
                    "reload" if name == "Reload auditd rules" else "restart"]}
            elif name == "Start auditd process":
                assert task.pop("ansible.builtin.systemd_service") == {"name": "auditd", "state": "started"}
                task["ansible.builtin.command"] = {"argv": [sys.executable, str(self.helper), "start"]}
                task["changed_when"] = False
        variables = dict(self.variables)
        variables["discovered_audit_rules"] = {
            "files": [{"path": str(path)} for path in sorted(self.fragment.parent.glob("*.rules"))]
        }
        # Redirect only the selected task/handler file paths, never host resources.
        selected = yaml.safe_load(yaml.safe_dump({"tasks": tasks, "handlers": handlers}).replace(
            "/etc/audit", str(self.audit)))
        play = {"hosts": "localhost", "connection": "local", "gather_facts": False,
                "become": False, "vars": variables, **selected}
        playbook = self.root / "play.yml"
        playbook.write_text(yaml.safe_dump([play], sort_keys=False))
        config = self.root / "ansible.cfg"
        config.write_text("[defaults]\nretry_files_enabled = False\n")
        env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1",
                   ANSIBLE_FORCE_COLOR="0", ANSIBLE_STDOUT_CALLBACK="default",
                   ANSIBLE_LOCAL_TEMP=str(self.root / "controller-tmp"),
                   ANSIBLE_REMOTE_TEMP=str(self.root / "module-tmp"))
        command = [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", str(playbook)]
        if check:
            command.append("--check")
        result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=120)
        assert result.returncode == 0, result.stdout
        recap = re.search(r"localhost\s+:.*changed=(\d+).*failed=0", result.stdout)
        assert recap, result.stdout
        return int(recap.group(1)), result.stdout


@pytest.fixture
def audit(tmp_path, augenrules_source):
    return AuditFixture(tmp_path, augenrules_source)


@pytest.mark.parametrize("path", ["normal", "immutable", "loginuid"])
@pytest.mark.parametrize("initial_mode", [0o600, 0o640])
def test_first_pass_finishes_compliant_and_next_two_passes_are_unchanged(audit, path, initial_mode):
    audit.reset(path, initial_mode)
    original_owner = (audit.rules.stat().st_uid, audit.rules.stat().st_gid)
    first, _ = audit.run(expected_reboot=path != "normal")
    assert first > 0
    assert mode(audit.rules) == mode(audit.fragment) == 0o600
    assert (audit.rules.stat().st_uid, audit.rules.stat().st_gid) == original_owner
    events = audit.events()
    assert [event["operation"] for event in events] == (
        ["reload"] if path == "normal" else ["restart"])
    assert events[0]["after"] == 0o640  # Real augenrules generated the permissive mode.
    assert audit.run()[0] == 0
    assert audit.run()[0] == 0
    assert audit.events() == events  # Neither repeat unnecessarily reloads/restarts.
    assert mode(audit.rules) == 0o600


def test_without_finalization_the_generator_reintroduces_group_access(audit):
    audit.run(finalization=False)
    assert mode(audit.rules) == 0o640
    assert audit.run(template=False, finalization=False)[0] == 1
    assert audit.run(template=False, finalization=False)[0] == 0


@pytest.mark.parametrize("disabled", ["rhel9stig_cat2", "rhel_09_653110", "rhel9stig_auditd_required"])
def test_disabled_guards_preserve_generated_mode(audit, disabled):
    audit.variables[disabled] = False
    audit.rules.chmod(0o640)
    audit.run(notify="Restart_auditd", control=False, template=False)
    assert mode(audit.rules) == 0o640


@pytest.mark.parametrize("enabled,expected", [(True, 0o600), (False, 0o640)])
def test_template_permissions_follow_the_selected_control(audit, enabled, expected):
    audit.variables["rhel_09_653110"] = enabled
    audit.fragment.chmod(0o640)
    audit.run(control=False)
    assert mode(audit.fragment) == expected
    assert mode(audit.rules) == expected


def test_direct_restart_listener_repairs_new_generated_file(audit):
    audit.rules.unlink()
    audit.run(control=False, template=False, notify="Restart_auditd")
    assert [event["operation"] for event in audit.events()] == ["restart", "start"]
    assert audit.events()[0]["before"] is None
    assert audit.events()[0]["after"] == 0o640
    assert mode(audit.rules) == 0o600


@pytest.mark.parametrize("exists", [True, False])
def test_restart_handler_check_mode_does_not_write_or_create_files(audit, exists):
    if exists:
        audit.rules.chmod(0o640)
        content = audit.rules.read_bytes()
    else:
        audit.rules.unlink()
    audit.run(control=False, template=False, notify="Restart_auditd", check=True)
    assert audit.events() == []
    assert audit.rules.exists() == exists
    if exists:
        assert mode(audit.rules) == 0o640
        assert audit.rules.read_bytes() == content


def test_template_check_mode_preserves_content_and_permissions(audit):
    audit.rules.chmod(0o640)
    audit.fragment.chmod(0o640)
    before = {path: (path.read_bytes(), mode(path)) for path in (audit.rules, audit.fragment)}
    audit.run(check=True)
    assert {path: (path.read_bytes(), mode(path)) for path in before} == before
    assert audit.events() == []


def test_absent_file_is_safe_when_service_handlers_are_skipped(audit):
    audit.rules.unlink()
    audit.variables["system_is_container"] = True
    audit.run(control=False, template=False, notify="auditd_checks")
    assert not audit.rules.exists()
    assert audit.events() == []


def test_stricter_owner_permissions_are_preserved(audit):
    audit.reset("normal", initial_mode=0o400, compliant_fragment=True)
    audit.run(control=False, template=False, notify="Restart_auditd")
    assert audit.events()[0]["before"] == audit.events()[0]["after"] == 0o400
    assert mode(audit.rules) == 0o400


def test_kernel_immutable_generator_exit_keeps_reboot_signal_and_repairs_mode(audit):
    audit.reset("immutable", initial_mode=0o640)
    content = audit.rules.read_bytes()
    audit.status.write_text("2\n")
    audit.run(control=False, expected_reboot=True)
    assert audit.rules.read_bytes() == content
    assert mode(audit.rules) == 0o600
    assert [event["operation"] for event in audit.events()] == ["restart"]


def test_unchanged_external_generation_preserves_final_permissions(audit):
    audit.run()
    assert "No change" in audit.generate()
    assert mode(audit.rules) == 0o600
    # A later external change still requires a subsequent role permission pass.
    extra = audit.fragment.parent / "extra.rules"
    extra.write_text("-w /tmp/audit-permission-fixture -p wa -k fixture\n")
    extra.chmod(0o600)
    audit.generate()
    assert mode(audit.rules) == 0o640
    assert audit.run()[0] == 1
    assert mode(audit.rules) == 0o600
    assert audit.run()[0] == 0


def test_reboot_generation_is_finalized_before_post_remediation_audit(audit):
    audit.reset("immutable", initial_mode=0o640)
    audit.status.write_text("2\n")
    audit.variables["skip_reboot"] = False
    audit.run(expected_reboot=True)
    events = audit.events()
    assert [event["operation"] for event in events] == ["restart", "reboot"]
    assert events[0]["after"] == 0o600  # Immutable kernel prevented generation.
    assert events[1]["after"] == 0o640  # Boot generated the new content.
    assert "-e 2" in audit.rules.read_text()
    assert mode(audit.rules) == 0o600
    assert audit.run()[0] == 0
    assert audit.run()[0] == 0
    assert audit.events() == events


def test_without_post_reboot_finalization_boot_can_reintroduce_group_access(audit):
    audit.reset("immutable")
    audit.status.write_text("2\n")
    audit.variables["skip_reboot"] = False
    audit.run(expected_reboot=True, after_reboot=False)
    assert mode(audit.rules) == 0o640


@pytest.mark.parametrize("exists", [True, False])
def test_post_reboot_finalization_is_safe_in_check_mode(audit, exists):
    if exists:
        audit.rules.chmod(0o640)
        content = audit.rules.read_bytes()
    else:
        audit.rules.unlink()
    audit.variables.update(change_requires_reboot=True, skip_reboot=False)
    audit.run(control=False, template=False, check=True, expected_reboot=True)
    assert audit.rules.exists() == exists
    if exists:
        assert mode(audit.rules) == 0o640
        assert audit.rules.read_bytes() == content
    assert audit.events() == []


@pytest.mark.parametrize("disabled", ["rhel9stig_cat2", "rhel_09_653110", "rhel9stig_auditd_required"])
def test_disabled_guards_apply_after_reboot_too(audit, disabled):
    audit.variables[disabled] = False
    audit.variables.update(change_requires_reboot=True, skip_reboot=False)
    audit.fragment.write_text("-f 2\n")
    audit.run(control=False, template=False, expected_reboot=True)
    assert [event["operation"] for event in audit.events()] == ["reboot"]
    assert mode(audit.rules) == 0o640
