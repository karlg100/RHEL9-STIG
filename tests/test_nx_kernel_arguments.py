"""Run control 213110 with a grubby stub; never access a host boot loader.

Requires pytest, PyYAML, and ansible-core >= 2.16 on PATH. Only grubby's
executable path is replaced; the role's conditions, parsing, assertions,
check-mode handling, and reboot notification execute unchanged.
"""

import copy
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROLE = Path(__file__).resolve().parents[1]

GRUBBY = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shlex
import sys

path = Path(os.environ["NX_STATE"])
state = json.loads(path.read_text())
args = sys.argv[1:]
state.setdefault("calls", []).append(args)
rc = 0
output = ""
if args == ["--info=ALL"]:
    state["probes"] = state.get("probes", 0) + 1
    after = state["probes"] > 1
    rc = state.get("post_probe_rc", 0) if after else state.get("probe_rc", 0)
    override = "post_probe_output" if after else "probe_output"
    if override in state:
        output = state[override]
    else:
        output = "\n".join(
            'index={index}\nkernel="/boot/vmlinuz-fixture-{index}"\nargs="{args}"\n'
            'root="UUID=fixture"\ntitle="fixture kernel {index}"'.format(**entry)
            for entry in state["entries"]
        )
elif len(args) == 2 and args[0].startswith("--update-kernel=") and args[1] == "--remove-args=noexec":
    rc = state.get("update_rc", 0)
    if not rc and not state.get("ineffective_update", False):
        assert args[0] == "--update-kernel=ALL"
        def remove_noexec(arguments):
            # Model grubby's removal by parameter name. ALL also updates the
            # boot-default sources; fixture fields represent those sources.
            tokens = [token for token in shlex.split(arguments) if token.split("=", 1)[0] != "noexec"]
            return " ".join('"' + token + '"' if any(c.isspace() for c in token) else token for token in tokens)
        for entry in state["entries"]:
            entry["args"] = remove_noexec(entry["args"])
        for field in ["defaults", "kernelopts"]:
            if field in state:
                state[field] = remove_noexec(state[field])
else:
    rc = 97
    output = "Unexpected stub invocation: " + repr(args)
path.write_text(json.dumps(state))
print(output)
if rc:
    print("fixture grubby failure", file=sys.stderr)
sys.exit(rc)
'''

CALLBACK = '''from ansible.plugins.callback import CallbackBase
import json
import os

class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "nx_results"
    def __init__(self):
        super().__init__()
        self.results = []
    def record(self, result, status):
        self.results.append({"task": result._task.get_name(), "status": status, "result": result._result})
    def v2_runner_on_ok(self, result):
        self.record(result, "ok")
    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.record(result, "failed")
    def v2_runner_on_skipped(self, result):
        self.record(result, "skipped")
    def v2_playbook_on_stats(self, stats):
        with open(os.environ["NX_RESULTS"], "w") as out:
            json.dump({"stats": stats.summarize("localhost"), "results": self.results}, out, default=str)
'''


def _rule():
    tasks = yaml.safe_load((ROLE / "tasks/Cat2/RHEL-09-213xxx.yml").read_text())
    return copy.deepcopy(next(task for task in tasks if "RHEL-09-213110" in task.get("name", "")))


@pytest.fixture
def run_rule(tmp_path):
    executable = shutil.which("ansible-playbook")
    assert executable, "ansible-playbook is required"
    stub = tmp_path / "grubby"
    stub.write_text(GRUBBY)
    stub.chmod(0o755)
    callbacks = tmp_path / "callbacks"
    callbacks.mkdir()
    (callbacks / "nx_results.py").write_text(CALLBACK)
    state_path = tmp_path / "state.json"
    output_path = tmp_path / "results.json"
    playbook = tmp_path / "play.yml"
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nhost_key_checking = False\nretry_files_enabled = False\n")

    def run(entries=None, *, state=None, architecture="x86_64", enabled=True,
            check=False, tags=None, skip_tags=None, prior_reboot=False, repeat=False):
        if not repeat:
            fixture = copy.deepcopy(state or {})
            fixture["entries"] = [{"index": i, "args": args} for i, args in enumerate(entries or [])]
            state_path.write_text(json.dumps(fixture))
        rule = _rule()
        for task in rule["block"]:
            assert "ansible.builtin.shell" not in task, "Unexpected shell execution in tested control"
            if "ansible.builtin.command" in task:
                command = task["ansible.builtin.command"]
                argv = shlex.split(command) if isinstance(command, str) else command["argv"]
                assert argv[0] == "grubby", "Only the harmless grubby fixture may execute"
                task["ansible.builtin.command"] = {"argv": [str(stub), *argv[1:]]}
        play = [{
            "name": "Test NX kernel arguments",
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "ansible_python_interpreter": os.path.realpath(sys.executable),
                "ansible_facts": {"architecture": architecture},
                "rhel_09_213110": enabled,
                "change_requires_reboot": prior_reboot,
            },
            "tasks": [rule, {"name": "Observe reboot flag", "ansible.builtin.debug": {"var": "change_requires_reboot"}, "tags": ["always"]}],
            "handlers": [{"name": "Change_requires_reboot", "ansible.builtin.set_fact": {"change_requires_reboot": True}}],
        }]
        playbook.write_text(yaml.safe_dump(play, sort_keys=False))
        command = [executable, "-i", "localhost,", str(playbook)]
        if check:
            command.append("--check")
        if tags:
            command.extend(["--tags", tags])
        if skip_tags:
            command.extend(["--skip-tags", skip_tags])
        env = {**os.environ, "NX_STATE": str(state_path), "NX_RESULTS": str(output_path),
               "ANSIBLE_CONFIG": str(config), "ANSIBLE_STDOUT_CALLBACK": "nx_results",
               "ANSIBLE_CALLBACK_PLUGINS": str(callbacks), "ANSIBLE_NOCOLOR": "1",
               "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible-local"),
               "ANSIBLE_REMOTE_TEMP": str(tmp_path / "ansible-remote")}
        completed = subprocess.run(command, env=env, text=True, capture_output=True, timeout=60, check=False)
        assert output_path.exists(), completed.stdout + completed.stderr
        result = json.loads(output_path.read_text())
        result["returncode"] = completed.returncode
        result["diagnostics"] = completed.stdout + completed.stderr
        result["state"] = json.loads(state_path.read_text())
        result["reboot_notified"] = any(item["task"] == "Change_requires_reboot" for item in result["results"])
        return result
    return run


def assert_success(result, changed=0, reboot=False):
    assert result["returncode"] == 0, result
    assert result["stats"]["failures"] == 0, result
    assert result["stats"]["changed"] == changed, result
    assert result["reboot_notified"] is reboot, result


@pytest.mark.parametrize("arguments", [
    "", "ro quiet", "noexec=on", "ro noexec=on quiet", "noexec32=off rootflags=noexec",
    "foo=noexec=off", 'note="keep noexec=off unchanged" noexec=on',
    '"note=noexec=off" noexec=on', "ro -- noexec=off", 'ro "--" noexec=off',
    'ro note="-- noexec=off"',
])
def test_correct_arguments_are_unchanged(run_rule, arguments):
    result = run_rule([arguments])
    assert_success(result)
    assert result["state"]["entries"][0]["args"] == arguments
    assert result["state"]["calls"] == [["--info=ALL"]]


@pytest.mark.parametrize("arguments", [
    "noexec=off", "noexec=offered", 'noexec="offered"', "ro noexec=off quiet", "noexec=on noexec=off",
    "noexec=off noexec=on noexec=off", 'noexec="off" quiet',
])
def test_disabling_override_is_repaired_once(run_rule, arguments):
    result = run_rule([arguments])
    assert_success(result, changed=1, reboot=True)
    tokens = shlex.split(result["state"]["entries"][0]["args"])
    assert all(token.split("=", 1)[0] != "noexec" for token in tokens)
    assert ["--update-kernel=ALL", "--remove-args=noexec"] in result["state"]["calls"]
    again = run_rule(repeat=True)
    assert_success(again)
    assert sum(call[0].startswith("--update-kernel=") for call in again["state"]["calls"]) == 1


@pytest.mark.parametrize("arguments", ['"noexec=off" quiet', '"noexec=off"suffix quiet'])
def test_quoted_override_cannot_be_silently_left_after_repair(run_rule, arguments):
    # Some grubby implementations cannot remove a fully quoted argument by
    # parameter name. Detection still triggers repair, and verification must
    # expose a remaining override instead of claiming successful enablement.
    result = run_rule([arguments], state={"ineffective_update": True})
    assert result["returncode"] != 0, result
    assert result["stats"]["failures"] == 1, result
    assert result["state"]["calls"] == [
        ["--info=ALL"], ["--update-kernel=ALL", "--remove-args=noexec"], ["--info=ALL"]]
    failure = next(item for item in result["results"] if item["status"] == "failed")
    assert "Confirm saved kernel arguments" in failure["task"]


def test_mixed_kernels_use_one_all_kernel_update(run_rule):
    entries = ["ro noexec=on console=ttyS0", "ro noexec=off noexec32=off", "ro", "quiet noexec=off"]
    result = run_rule(entries)
    assert_success(result, changed=1, reboot=True)
    assert [call for call in result["state"]["calls"] if call[0].startswith("--update-kernel=")] == [
        ["--update-kernel=ALL", "--remove-args=noexec"]]
    assert result["state"]["entries"][0]["args"] == "ro console=ttyS0"
    assert result["state"]["entries"][2]["args"] == entries[2]
    assert "noexec32=off" in result["state"]["entries"][1]["args"]
    assert_success(run_rule(repeat=True))


@pytest.mark.parametrize("architecture", ["aarch64", "ppc64le", "s390x"])
def test_non_x86_does_not_apply_x86_parameter_remediation(run_rule, architecture):
    result = run_rule(["noexec=off"], architecture=architecture)
    assert_success(result)
    assert result["state"].get("calls", []) == []


@pytest.mark.parametrize("kwargs", [{"enabled": False}, {"tags": "unrelated"}, {"skip_tags": "RHEL-09-213110"}])
def test_disabled_and_unselected_control(run_rule, kwargs):
    result = run_rule(["noexec=off"], **kwargs)
    assert_success(result)
    assert result["state"].get("calls", []) == []


def test_control_tag_selects_real_repair(run_rule):
    assert_success(run_rule(["noexec=off"], tags="RHEL-09-213110"), changed=1, reboot=True)


@pytest.mark.parametrize("arguments,changed", [("noexec=on", 0), ("noexec=off", 1)])
def test_check_mode_only_reads_and_predicts(run_rule, arguments, changed):
    result = run_rule([arguments], check=True)
    assert_success(result, changed=changed)
    assert result["state"]["calls"] == [["--info=ALL"]]
    assert result["state"]["entries"][0]["args"] == arguments


@pytest.mark.parametrize("fixture", [
    {"probe_rc": 1}, {"probe_output": ""}, {"probe_output": 'index=0\nkernel="/boot/fixture"'},
    {"probe_output": 'index=0\nargs=ro noexec=off'},
    {"probe_output": 'index=0\nargs="noexec=on"\nindex=0\nargs="noexec=off"'},
    {"probe_output": 'index=0\nargs="noexec=on"\nargs="noexec=off"'},
    {"probe_output": 'index=bad\nargs="noexec=off"'},
])
def test_probe_failures_are_visible_without_updates(run_rule, fixture):
    result = run_rule(["noexec=off"], state=fixture)
    assert result["returncode"] != 0, result
    assert result["stats"]["failures"] == 1, result
    assert result["state"]["calls"] == [["--info=ALL"]]
    assert not result["reboot_notified"]


def test_unbalanced_argument_quotes_fail_before_repair(run_rule):
    result = run_rule(['ro note="unterminated noexec=off'])
    assert result["returncode"] != 0, result
    assert result["state"]["calls"] == [["--info=ALL"]]


@pytest.mark.parametrize("fixture", [{"update_rc": 1}, {"ineffective_update": True},
                                     {"post_probe_rc": 1}, {"post_probe_output": ""},
                                     {"post_probe_output": 'index=0\nargs="ro"\nindex=bad'}])
def test_failed_or_unverified_repairs_fail(run_rule, fixture):
    result = run_rule(["noexec=off"], state=fixture)
    assert result["returncode"] != 0, result
    assert result["stats"]["failures"] == 1, result


def test_existing_reboot_requirement_is_not_cleared(run_rule):
    result = run_rule(["noexec=on"], prior_reboot=True)
    assert_success(result)
    observed = next(item for item in result["results"] if item["task"] == "Observe reboot flag")
    assert observed["result"]["change_requires_reboot"] is True


def test_real_repair_uses_grubby_all_default_source_semantics(run_rule):
    result = run_rule(["ro noexec=off"], state={"defaults": "ro noexec=off quiet", "kernelopts": "noexec=off console=ttyS0"})
    assert_success(result, changed=1, reboot=True)
    assert result["state"]["defaults"] == "ro quiet"
    assert result["state"]["kernelopts"] == "console=ttyS0"


def test_default_template_only_drift_is_not_claimed_as_detected(run_rule):
    result = run_rule(["ro noexec=on"], state={"defaults": "ro noexec=off"})
    assert_success(result)
    assert result["state"]["defaults"] == "ro noexec=off"
    assert result["state"]["calls"] == [["--info=ALL"]]


@pytest.mark.parametrize("entries,check", [
    (["noexec=off -- noexec=init-setting"], False),
    (["noexec=off", "ro -- noexec=init-setting"], False),
    (["noexec=off", 'ro "--" noexec'], False),
    (["noexec=off", "ro -- noexec=init-setting"], True),
])
def test_all_update_cannot_remove_init_arguments(run_rule, entries, check):
    result = run_rule(entries, check=check)
    assert result["returncode"] != 0, result
    assert result["stats"]["failures"] == 1, result
    assert result["state"]["calls"] == [["--info=ALL"]]
    assert [entry["args"] for entry in result["state"]["entries"]] == entries
    failure = next(item for item in result["results"] if item["status"] == "failed")
    assert "Require init arguments safe" in failure["task"]


def test_terminator_inside_parameter_value_does_not_hide_override(run_rule):
    result = run_rule(['note="-- noexec=off" noexec=off'])
    assert_success(result, changed=1, reboot=True)
    assert result["state"]["entries"][0]["args"] == '"note=-- noexec=off"'
    assert_success(run_rule(repeat=True))
