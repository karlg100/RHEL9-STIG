#!/usr/bin/env python3
"""Run the actual boot controls against alternate fstab files, never real mounts.

Requires PyYAML, ansible-core >= 2.16 and ansible.posix (including its JSON
callback). Use --baseline-ref to reproduce the original two-pass failure.
"""

import argparse
import base64
import copy
import json
import os
import subprocess
import tempfile
from pathlib import Path

import yaml

VERSION = 9
CONTROLS = ["231095", "231100"]
TASK_FILE = "tasks/Cat2/RHEL-09-231xxx.yml"
HANDLER = "Change_requires_reboot"
ROLE = f"rhel{VERSION}stig"
REPO = Path(__file__).resolve().parents[1]


def control_tasks(source):
    tasks = yaml.safe_load(source)
    return [
        copy.deepcopy(
            next(
                t
                for t in tasks
                if f"RHEL-{VERSION:02d}-{number} |" in t.get("name", "")
            )
        )
        for number in CONTROLS
    ]


def cases():
    prefix = "UUID=saved-boot\t/boot\txfs\t"
    suffix = "\t1\t2 # keep these fields\n"

    def row(options):
        return prefix + options + suffix

    base = row("rw,relatime,x-systemd.device-timeout=30")
    result = []
    for nodev in (False, True):
        for nosuid in (False, True):
            options = "rw,relatime,x-systemd.device-timeout=30"
            if nodev:
                options += ",nodev"
            if nosuid:
                options += ",nosuid"
            result.append(
                dict(
                    name=f"flags_{int(nodev)}{int(nosuid)}",
                    nodev=nodev,
                    nosuid=nosuid,
                    initial=base,
                    expected=row(options),
                    changes=int(nodev) + int(nosuid),
                )
            )
    result += [
        dict(
            name="saved_compliant_live_stale",
            initial=row("rw,nodev,nosuid"),
            expected=row("rw,nodev,nosuid"),
            changes=0,
        ),
        dict(
            name="live_compliant_saved_deficient",
            initial=base,
            live="rw,nodev,nosuid",
            expected=row("rw,relatime,x-systemd.device-timeout=30,nodev,nosuid"),
            changes=2,
        ),
        dict(
            name="nosuid_keeps_unselected_nodev",
            nodev=False,
            initial=row("rw,nodev"),
            expected=row("rw,nodev,nosuid"),
            changes=1,
        ),
        dict(
            name="nodev_keeps_unselected_nosuid",
            nosuid=False,
            initial=row("rw,nosuid"),
            expected=row("rw,nosuid,nodev"),
            changes=1,
        ),
        dict(
            name="remove_conflicting_permissive_options",
            initial=row("rw,dev,suid,nodev,nosuid"),
            expected=row("rw,nodev,nosuid"),
            changes=2,
        ),
        dict(
            name="case_sensitive_options",
            initial=row("rw,X-option=Value,x-option=value"),
            expected=row("rw,X-option=Value,x-option=value,nodev,nosuid"),
            changes=2,
        ),
        dict(
            name="preserve_restriction_duplicates",
            initial=row("rw,nodev,nodev,nosuid,nosuid"),
            expected=row("rw,nodev,nodev,nosuid,nosuid"),
            changes=0,
        ),
        dict(
            name="preserve_device_source",
            initial="/dev/vda3 /boot ext4 defaults 1 2\n",
            expected="/dev/vda3 /boot ext4 defaults,nodev,nosuid 1 2\n",
            changes=2,
        ),
        dict(
            name="preserve_label_source",
            initial=r"LABEL=boot\040volume /boot ext4 defaults 1 2" + "\n",
            expected=r"LABEL=boot\040volume /boot ext4 defaults,nodev,nosuid 1 2"
            + "\n",
            changes=2,
        ),
        dict(
            name="ignore_commented_entry",
            initial="# /dev/old /boot xfs defaults 0 0\n" + base,
            expected="# /dev/old /boot xfs defaults 0 0\n"
            + row("rw,relatime,x-systemd.device-timeout=30,nodev,nosuid"),
            changes=2,
        ),
        dict(
            name="create_missing_entry",
            initial="# no boot entry\n",
            expected=(
                "# no boot entry\n"
                "UUID=guest-boot /boot xfs rw,relatime,nodev,nosuid 0 0\n"
            ),
            changes=2,
        ),
        dict(
            name="create_without_uuid",
            uuid="",
            initial="",
            expected="/dev/test-boot /boot xfs rw,relatime,nodev,nosuid 0 0\n",
            changes=2,
        ),
        dict(
            name="no_separate_boot",
            mounted=False,
            initial=base,
            expected=base,
            changes=0,
        ),
        dict(
            name="firmware_guard",
            legacy=False,
            initial=base,
            expected=row(
                "rw,relatime,x-systemd.device-timeout=30"
                + ("" if VERSION == 9 else ",nodev")
                + ",nosuid"
            ),
            changes=1 if VERSION == 9 else 2,
        ),
        dict(name="check_mode", check=True, initial=base, expected=base, changes=2),
        dict(
            name="check_missing_entry", check=True, initial="", expected="", changes=2
        ),
        dict(
            name="check_compliant",
            check=True,
            initial=row("rw,nodev,nosuid"),
            expected=row("rw,nodev,nosuid"),
            changes=0,
        ),
    ]
    result += [
        dict(
            name="preserve_unselected_ro_order",
            nosuid=False,
            initial=row("ro,rw,ro"),
            expected=row("ro,rw,ro,nodev"),
            changes=1,
        ),
        dict(
            name="preserve_unselected_dev_order",
            nodev=False,
            initial=row("nodev,dev,nodev"),
            expected=row("nodev,dev,nodev,nosuid"),
            changes=1,
        ),
        dict(
            name="preserve_escaped_option",
            initial=row(r"rw,x-systemd.requires=/mnt/foo\040bar"),
            expected=row(r"rw,x-systemd.requires=/mnt/foo\040bar,nodev,nosuid"),
            changes=2,
        ),
        dict(
            name="crlf_entry",
            initial="UUID=boot /boot xfs defaults 1 2\r\n",
            expected="UUID=boot /boot xfs defaults,nodev,nosuid 1 2\r\n",
            changes=2,
        ),
    ]
    return result


def run_cases(selected, args, directory, source, tags=None):
    plays = []
    inputs = {}
    for case in selected:
        fixture = directory / (case["name"] + ".fstab")
        fixture.write_text(case["initial"])
        inputs[case["name"]] = fixture
        helper = directory / (case["name"] + "-helper.yml")
        if not args.baseline_ref:
            helper_source = (REPO / "tasks/boot_mount_options.yml").read_text()
            helper_source = helper_source.replace("/etc/fstab", str(fixture))
            helper_tasks = yaml.safe_load(helper_source)
            for task in helper_tasks:
                if "ansible.posix.mount" in task:
                    assert task["ansible.posix.mount"]["state"] == "present"
                    task["ansible.posix.mount"]["fstab"] = str(fixture)
            helper.write_text(yaml.safe_dump(helper_tasks, sort_keys=False))
        tasks = control_tasks(source)
        for task in tasks:
            task["tags"] = task.get("tags", []) + ["medium"]
            if "ansible.posix.mount" in task:
                assert task["ansible.posix.mount"]["state"] == "present"
                task["ansible.posix.mount"]["fstab"] = str(fixture)
            else:
                task["block"][0]["ansible.builtin.include_tasks"]["file"] = str(helper)
        play_tasks = []
        for n in (1, 2, 3):
            play_tasks += [
                {
                    "name": f"Begin pass {n}",
                    "ansible.builtin.debug": {"msg": n},
                    "tags": ["always"],
                },
                *copy.deepcopy(tasks),
                {
                    "name": "Flush notifications",
                    "ansible.builtin.meta": "flush_handlers",
                    "tags": ["always"],
                },
                {
                    "name": f"Observe fstab pass {n}",
                    "ansible.builtin.slurp": {"src": str(fixture)},
                    "tags": ["always"],
                },
            ]
        variables = {
            f"{ROLE}_legacy_boot": case.get("legacy", True),
            "ansible_python_interpreter": args.python,
            "ansible_facts": {
                "mounts": (
                    [
                        dict(
                            mount="/boot",
                            device="/dev/test-boot",
                            uuid=case.get("uuid", "guest-boot"),
                            fstype="xfs",
                            options=case.get("live", "rw,relatime"),
                        )
                    ]
                    if case.get("mounted", True)
                    else []
                )
            },
        }
        for control, enabled in zip(
            CONTROLS, [case.get("nodev", True), case.get("nosuid", True)]
        ):
            variables[("rhel_09_" if VERSION == 9 else "rhel10stig_") + control] = (
                enabled
            )
        plays.append(
            dict(
                name=case["name"],
                hosts="localhost",
                connection="local",
                gather_facts=False,
                become=False,
                check_mode=case.get("check", False),
                vars=variables,
                tasks=play_tasks,
                handlers=[
                    {
                        "name": HANDLER,
                        "ansible.builtin.set_fact": {"test_reboot_notified": True},
                    }
                ],
            )
        )
    playfile = directory / ("play-" + str(len(selected)) + "-" + str(tags) + ".yml")
    playfile.write_text(yaml.safe_dump(plays, sort_keys=False))
    env = os.environ.copy()
    env.update(
        ANSIBLE_STDOUT_CALLBACK="ansible.posix.json",
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_LOCAL_TEMP=str(directory / "local"),
        ANSIBLE_REMOTE_TEMP=str(directory / "remote"),
    )
    cmd = [args.ansible_playbook, "-i", "localhost,", str(playfile)]
    if tags:
        cmd += ["--tags", tags]
    result = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if args.output_dir:
        output = Path(args.output_dir)
        output.mkdir(parents=True, exist_ok=True)
        label = selected[0]["name"] if len(selected) == 1 else "matrix"
        (output / (label + ".json")).write_text(result.stdout)
        (output / (label + ".stderr")).write_text(result.stderr)
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(result.stdout + "\n" + result.stderr) from exc
    if not any(c.get("error") for c in selected):
        assert result.returncode == 0, result.stdout + "\n" + result.stderr
    outcomes = []
    for case, play in zip(selected, data["plays"]):
        counts = [0, 0, 0]
        notifications = [0, 0, 0]
        observations = []
        phase = 0
        for task in play["tasks"]:
            name = task["task"]["name"]
            if name.startswith("Begin pass "):
                phase = int(name.rsplit(" ", 1)[1]) - 1
            host = task["hosts"].get("localhost", {})
            counts[phase] += bool(host.get("changed"))
            if name == HANDLER and not host.get("skipped"):
                notifications[phase] += 1
            if name.startswith("Observe fstab pass "):
                observations.append(base64.b64decode(host["content"]).decode())
        if case.get("error"):
            assert (
                result.returncode != 0 and data["stats"]["localhost"]["failures"] == 1
            )
            assert (
                not any(counts) and inputs[case["name"]].read_text() == case["initial"]
            )
        else:
            expected_counts = (
                [2, 2, 2]
                if args.baseline_ref
                else (
                    [case["changes"]] * 3
                    if case.get("check")
                    else [case["changes"], 0, 0]
                )
            )
            assert counts == expected_counts, (case["name"], counts, expected_counts)
            assert notifications == [int(n > 0) for n in expected_counts], (
                case["name"],
                notifications,
            )
            assert observations == [case["expected"]] * 3, (
                case["name"],
                observations,
                case["expected"],
            )
        outcomes.append(
            {
                "case": case["name"],
                "changes": counts,
                "notifications": notifications,
                "passed": True,
            }
        )
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible-playbook", default="ansible-playbook")
    parser.add_argument("--python", default=os.sys.executable)
    parser.add_argument("--output-dir")
    parser.add_argument("--baseline-ref")
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    source = (
        subprocess.check_output(
            ["git", "show", args.baseline_ref + ":" + TASK_FILE], cwd=REPO, text=True
        )
        if args.baseline_ref
        else (REPO / TASK_FILE).read_text()
    )
    with tempfile.TemporaryDirectory(prefix="boot-mount-regression-") as name:
        directory = Path(name)
        if args.baseline_ref:
            selected = [
                dict(
                    name="baseline_conflicting_writers",
                    initial="UUID=guest-boot /boot xfs rw,relatime 0 0\n",
                    expected="UUID=guest-boot /boot xfs rw,relatime,nodev,nosuid 0 0\n",
                    changes=2,
                )
            ]
            results = run_cases(selected, args, directory, source)
        else:
            selected = cases()
            if args.case:
                selected = [c for c in selected if c["name"] in args.case]
            results = run_cases(selected, args, directory, source)
            for i, option in enumerate([] if args.case else ["nodev", "nosuid"]):
                c = dict(
                    name="tag_" + option,
                    initial="UUID=guest-boot /boot xfs defaults 1 2\n",
                    expected=f"UUID=guest-boot /boot xfs defaults,{option} 1 2\n",
                    changes=1,
                )
                results += run_cases(
                    [c],
                    args,
                    directory,
                    source,
                    tags=f"RHEL-{VERSION:02d}-{CONTROLS[i]}",
                )
            for c in (
                []
                if args.case
                else [
                    dict(
                        name="duplicate_entries",
                        initial=(
                            "UUID=a /boot xfs defaults 0 0\n"
                            "UUID=b /boot xfs defaults 0 0\n"
                        ),
                        error=True,
                    ),
                    dict(
                        name="malformed_entry", initial="UUID=a /boot xfs\n", error=True
                    ),
                    dict(
                        name="missing_options",
                        initial="UUID=a /boot xfs # missing options\n",
                        error=True,
                    ),
                    dict(
                        name="missing_filesystem_type",
                        initial="UUID=a /boot # missing filesystem type and options\n",
                        error=True,
                    ),
                ]
            ):
                results += run_cases([c], args, directory, source)
    if args.output_dir:
        (Path(args.output_dir) / "summary.json").write_text(
            json.dumps(results, indent=2) + "\n"
        )
    print(
        json.dumps(
            {
                "version": VERSION,
                "baseline": bool(args.baseline_ref),
                "cases": len(results),
                "all_passed": True,
            }
        )
    )


if __name__ == "__main__":
    main()
