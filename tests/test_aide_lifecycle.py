"""Exercise the role's AIDE lifecycle with real Ansible and temporary databases.

Run with a Python environment containing ansible-core, pytest and PyYAML:
    python -m pytest tests/test_aide_lifecycle.py -q

Only package operations and the AIDE executable are stubbed. The actual role
selection, handler flush, stat/find operations, database promotion, conditions
and warning bookkeeping run unchanged against files in pytest's temporary tree.
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
CALLBACK = '''from ansible.plugins.callback import CallbackBase
import json
class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = 'stdout'
    CALLBACK_NAME = 'aide_test'
    def __init__(self):
        super().__init__()
        self.events = []
    def record(self, result, status):
        self.events.append({'name': result._task.get_name(), 'status': status,
                            'result': result._result})
    def v2_runner_on_ok(self, result):
        self.record(result, 'ok')
    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.record(result, 'failed')
    def v2_runner_on_skipped(self, result):
        self.record(result, 'skipped')
    def v2_playbook_on_stats(self, stats):
        print('AIDE_TEST_RESULT=' + json.dumps({
            'events': self.events, 'stats': stats.summarize('localhost')}))
'''
AIDE = '''import json
import os
from pathlib import Path
import sys
with Path(os.environ['AIDE_CALLS']).open('a') as log:
    log.write(json.dumps({'operation': sys.argv[1],
                         'after_handler': Path(os.environ['AIDE_HANDLER']).exists()}) + '\\n')
if sys.argv[1] == '--init':
    rc = int(os.environ['AIDE_INIT_RC'])
    if rc == 0:
        Path(os.environ['AIDE_NEW_DB']).write_text('new baseline\\n')
else:
    rc = int(os.environ['AIDE_CHECK_RC'])
sys.exit(rc)
'''


def read_tasks(path):
    return yaml.safe_load((ROOT / path).read_text())


class Lifecycle:
    def __init__(self, directory):
        self.directory = directory
        self.db = directory / 'database with spaces' / 'aide.db.gz'
        self.db.parent.mkdir()
        self.new_db = self.db.with_name('aide.db.new.gz')
        self.calls = directory / 'calls.jsonl'
        self.marker = directory / 'handler-complete'
        self.script = directory / 'fake_aide.py'
        self.script.write_text(AIDE)
        callbacks = directory / 'callback_plugins'
        callbacks.mkdir()
        (callbacks / 'aide_test.py').write_text(CALLBACK)
        self.defaults = {
            'ansible_python_interpreter': str(Path(sys.executable).resolve()),
            'rhel9stig_cat2': True,
            'rhel_09_651010': True,
            'rhel9stig_use_aide': True,
            'rhel9stig_aide_db_recreate': False,
            'rhel9stig_aide_db_file_age': '1w',
            'rhel9stig_aide_db_file': str(self.db),
            'rhel9stig_aide_db_new_file': str(self.new_db),
            'warn_count': 0,
            'warn_control_list': '',
        }
        main = read_tasks('tasks/main.yml')
        category = deepcopy(next(task for task in main if task['name'] == 'Include CAT II patches'))
        category['ansible.builtin.import_tasks']['file'] = 'selected-control.yml'
        package = deepcopy(read_tasks('tasks/Cat2/RHEL-09-651xxx.yml')[0])
        for task in package['block']:
            for module in ('ansible.builtin.package', 'ansible.builtin.package_facts'):
                if module in task:
                    del task[module]
                    task['ansible.builtin.debug'] = {'msg': 'Package fixture: already installed'}
        self.write('selected-control.yml', [package])
        lifecycle = deepcopy(read_tasks('tasks/aide.yml'))
        for task in lifecycle:
            command = task.get('ansible.builtin.command')
            if isinstance(command, str) and command.startswith('/usr/sbin/aide '):
                task['ansible.builtin.command'] = {
                    'argv': [str(Path(sys.executable).resolve()), str(self.script), command.split()[1]]
                }
        self.write('aide.yml', lifecycle)
        self.write('warning_facts.yml', read_tasks('tasks/warning_facts.yml'))
        self.flush = deepcopy(next(task for task in main if task['name'] == 'Flush handlers'))
        self.hook = deepcopy(next(task for task in main
                                  if task.get('ansible.builtin.import_tasks', {}).get('file') == 'aide.yml'))
        self.category = category

    def write(self, name, value):
        (self.directory / name).write_text(yaml.safe_dump(value, sort_keys=False))

    def seed(self, age=0):
        self.db.write_text('existing baseline\n')
        stamp = time.time() - age
        os.utime(self.db, (stamp, stamp))
        return self.db.read_bytes(), self.db.stat().st_mtime_ns

    def run(self, *, variables=None, invocations=None, check=False, tags=None,
            skip_tags=None, check_rc=0, init_rc=0, handler=False):
        tasks = [self.category]
        if handler:
            tasks.append({'name': 'Fixture remediation notification', 'tags': 'always',
                          'ansible.builtin.debug': {'msg': 'Queue fixture remediation'},
                          'changed_when': True, 'notify': 'Fixture remediation'})
        tasks.extend([self.flush, self.hook])
        self.write('lifecycle.yml', tasks)
        play = [{
            'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
            'vars': dict(self.defaults, **(variables or {})),
            'environment': {'AIDE_CALLS': str(self.calls), 'AIDE_NEW_DB': str(self.new_db),
                            'AIDE_HANDLER': str(self.marker), 'AIDE_CHECK_RC': str(check_rc),
                            'AIDE_INIT_RC': str(init_rc)},
            'tasks': [
                {'ansible.builtin.import_tasks': 'lifecycle.yml', 'vars': values}
                for values in (invocations or [{}])
            ] + [{'name': 'Fixture final warning state', 'tags': 'always',
                  'ansible.builtin.debug': {'msg': {'warnings': '{{ warn_count | int }}',
                                                  'controls': '{{ warn_control_list }}'}}}],
            'handlers': [{'name': 'Fixture remediation', 'ansible.builtin.copy': {
                'dest': str(self.marker), 'content': 'remediated\n', 'mode': '0600'}}],
        }]
        self.write('playbook.yml', play)
        self.calls.unlink(missing_ok=True)
        command = [sys.executable, '-m', 'ansible.cli.playbook', '-i', 'localhost,',
                   str(self.directory / 'playbook.yml')]
        if check:
            command.append('--check')
        if tags:
            command.extend(['--tags', tags])
        if skip_tags:
            command.extend(['--skip-tags', skip_tags])
        env = dict(os.environ, ANSIBLE_STDOUT_CALLBACK='aide_test', ANSIBLE_NOCOLOR='1',
                   ANSIBLE_CALLBACK_PLUGINS=str(self.directory / 'callback_plugins'),
                   ANSIBLE_LOCAL_TEMP=str(self.directory / 'ansible-local'),
                   ANSIBLE_REMOTE_TEMP=str(self.directory / 'ansible-remote'))
        completed = subprocess.run(command, cwd=self.directory, env=env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        (self.directory / 'last-run.log').write_text(completed.stdout)
        lines = [line for line in completed.stdout.splitlines() if line.startswith('AIDE_TEST_RESULT=')]
        assert lines, completed.stdout
        result = json.loads(lines[-1].split('=', 1)[1])
        result['rc'] = completed.returncode
        result['calls'] = [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []
        return result


@pytest.fixture
def lifecycle(tmp_path):
    return Lifecycle(tmp_path)


def successful(result, *, changes, warnings=0):
    assert result['rc'] == 0, result
    assert result['stats']['changed'] == changes, result
    state = next(event['result']['msg'] for event in result['events']
                 if event['name'] == 'Fixture final warning state')
    assert int(state['warnings']) == warnings, result
    if warnings:
        assert 'RHEL-09-651010-Aide-Check' in state['controls']


def operations(result):
    return [call['operation'] for call in result['calls']]


def test_fresh_database_is_checked_without_changes_on_repeated_runs(lifecycle):
    original = lifecycle.seed()
    for _ in range(2):
        result = lifecycle.run()
        successful(result, changes=0)
        assert operations(result) == ['--check']
        assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


@pytest.mark.parametrize('condition', ['missing', 'expired', 'forced'])
def test_database_builds_then_next_run_is_unchanged(lifecycle, condition):
    if condition != 'missing':
        lifecycle.seed(age=14 * 86400 if condition == 'expired' else 0)
    result = lifecycle.run(variables={'rhel9stig_aide_db_recreate': condition == 'forced'})
    successful(result, changes=2)
    assert operations(result) == ['--init']
    assert lifecycle.db.read_text() == 'new baseline\n'
    assert not lifecycle.new_db.exists()
    result = lifecycle.run()
    successful(result, changes=0)
    assert operations(result) == ['--check']


@pytest.mark.parametrize('check_rc', [1, 4, 5, 7])
def test_existing_integrity_warning_codes_stay_unchanged(lifecycle, check_rc):
    original = lifecycle.seed()
    result = lifecycle.run(check_rc=check_rc)
    successful(result, changes=0, warnings=1)
    assert operations(result) == ['--check']
    assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


@pytest.mark.parametrize('check_rc', [2, 3, 6, 16])
def test_existing_unaccepted_comparison_codes_still_fail(lifecycle, check_rc):
    original = lifecycle.seed()
    result = lifecycle.run(check_rc=check_rc)
    assert result['rc'] != 0
    assert result['stats']['failures'] == 1
    failure = next(event for event in result['events'] if event['status'] == 'failed')
    assert failure['result']['rc'] == check_rc
    assert not failure['result']['changed']
    assert operations(result) == ['--check']
    assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


@pytest.mark.parametrize('guard', ['rhel9stig_cat2', 'rhel_09_651010', 'rhel9stig_use_aide'])
def test_disabled_guards_do_not_touch_database(lifecycle, guard):
    original = lifecycle.seed(age=14 * 86400)
    result = lifecycle.run(variables={guard: False, 'rhel9stig_aide_db_recreate': True})
    successful(result, changes=0)
    assert not result['calls']
    assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


@pytest.mark.parametrize('state', ['missing', 'fresh', 'expired', 'forced'])
def test_check_mode_never_executes_aide_or_changes_database(lifecycle, state):
    original = None if state == 'missing' else lifecycle.seed(age=14 * 86400 if state == 'expired' else 0)
    result = lifecycle.run(check=True, variables={'rhel9stig_aide_db_recreate': state == 'forced'})
    successful(result, changes=0)
    assert not result['calls']
    assert not lifecycle.new_db.exists()
    if original is None:
        assert not lifecycle.db.exists()
    else:
        assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


@pytest.mark.parametrize('tags,skip_tags,expected', [
    ('RHEL-09-651010', None, ['--check']),
    ('aide', None, ['--check']),
    ('medium', None, ['--check']),
    ('unrelated-control', None, []),
    (None, 'RHEL-09-651010', []),
    (None, 'medium', []),
])
def test_control_and_inherited_tags_preserved(lifecycle, tags, skip_tags, expected):
    lifecycle.seed()
    result = lifecycle.run(tags=tags, skip_tags=skip_tags)
    successful(result, changes=0)
    assert operations(result) == expected


def test_baseline_build_waits_for_remediation_handlers(lifecycle):
    result = lifecycle.run(handler=True)
    assert result['rc'] == 0, result
    assert result['calls'] == [{'operation': '--init', 'after_handler': True}]
    assert lifecycle.db.read_text() == 'new baseline\n'


def test_failed_build_preserves_existing_database(lifecycle):
    original = lifecycle.seed(age=14 * 86400)
    result = lifecycle.run(init_rc=16)
    assert result['rc'] != 0
    assert operations(result) == ['--init']
    assert (lifecycle.db.read_bytes(), lifecycle.db.stat().st_mtime_ns) == original


def test_repeated_inclusion_refreshes_lifecycle_state(lifecycle):
    result = lifecycle.run(invocations=[{}, {}, {'rhel9stig_aide_db_recreate': True}, {}])
    successful(result, changes=4)
    assert operations(result) == ['--init', '--check', '--init', '--check']


def test_late_hook_preserves_selection_and_runs_before_reboot():
    main = read_tasks('tasks/main.yml')
    hook_index = next(index for index, task in enumerate(main)
                      if task.get('ansible.builtin.import_tasks', {}).get('file') == 'aide.yml')
    assert main[hook_index - 1]['ansible.builtin.meta'] == 'flush_handlers'
    assert main[hook_index + 1]['name'] == 'Reboot system if changes require it and not skipped'
    hook = main[hook_index]
    package = read_tasks('tasks/Cat2/RHEL-09-651xxx.yml')[0]
    category = next(task for task in main if task['name'] == 'Include CAT II patches')
    assert set(hook['tags']) == set(package['tags']) | set(category['tags'])
    assert set(hook['when']) == set(package['when']) | {category['when']}
    assert 'Build_aide_db' not in (ROOT / 'handlers/main.yml').read_text()
