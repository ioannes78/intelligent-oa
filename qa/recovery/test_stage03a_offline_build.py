"""Synthetic path/orchestration tests; never execute a product tool or service."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'stage03a_offline_build', Path(__file__).resolve().parents[2] / 'scripts/dev/stage03a-offline-build.py')
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class Stage03aBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tools = self.root / 'tools'
        self.m2 = self.root / 'm2'
        self.cache = self.root / 'npm'
        self.run = self.root / 'run'
        self.m2.mkdir()
        (self.cache / '_cacache').mkdir(parents=True)
        for relative in (f'{runner.JDK}/bin/javac', f'{runner.MAVEN}/bin/mvn'):
            tool = self.tools / relative
            tool.parent.mkdir(parents=True)
            tool.touch(mode=0o700)
        self.args = ['--build-tools', str(self.tools), '--m2-cache', str(self.m2),
                     '--npm-cache', str(self.cache), '--run-dir', str(self.run)]

    def test_path_only_does_not_execute_or_create_a_run(self):
        with patch.object(runner.shutil, 'which', return_value='/fixture/command'), \
             patch.object(runner, 'build') as build, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, runner.main(self.args + ['--check-only']))
            build.assert_not_called()
        self.assertFalse(self.run.exists())

    def test_missing_paths_or_existing_target_fail_before_any_build(self):
        self.run.mkdir()
        with patch.object(runner.shutil, 'which', return_value='/fixture/command'), \
             patch.object(runner, 'build') as build, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(2, runner.main(self.args))
            self.assertEqual(2, runner.main([*self.args, '--m2-cache', str(self.root / 'missing')]))
            build.assert_not_called()

    def test_copy_omits_configs_and_rejects_links(self):
        (self.m2 / 'fixture.jar').write_text('synthetic')
        (self.m2 / '.npmrc').write_text('not-copyable')
        (self.m2 / 'settings.xml').write_text('not-copyable')
        target = self.root / 'target'
        runner.copy_tree(self.m2, target, ('settings.xml',))
        self.assertEqual(['fixture.jar'], [p.name for p in target.iterdir()])
        (self.m2 / 'link').symlink_to(self.m2 / 'fixture.jar')
        with self.assertRaises(ValueError):
            runner.copy_tree(self.m2, self.root / 'link-run')
        alias = self.root / 'alias'
        alias.symlink_to(self.cache, target_is_directory=True)
        with self.assertRaises(ValueError):
            runner.source_path(alias / '_cacache')

    def test_build_uses_fresh_copies_offline_and_tests_are_not_skipped(self):
        (self.m2 / 'fixture.jar').write_text('synthetic')
        copy_tree = runner.copy_tree

        def add_test_fixture(source, target, excluded=()):
            copy_tree(source, target, excluded)
            if target == self.run / 'web/tests':
                (target / 'new-suite.test.mjs').touch()
                (target / 'helper.mjs').touch()

        with patch.object(runner.shutil, 'which', return_value='/fixture/command'), \
             patch.object(runner, 'call') as call, \
             patch.object(runner, 'copy_tree', side_effect=add_test_fixture), \
             patch.dict(os.environ, {'MAVEN_ARGS': 'synthetic', 'NPM_TOKEN': 'synthetic', 'RAYON_NUM_THREADS': '99'}), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, runner.main(self.args))
        mvn, ci, web, web_tests = [call_args.args for call_args in call.call_args_list]
        self.assertIn('-o', mvn[0])
        self.assertIn('package', mvn[0])
        self.assertFalse(any('skipTests' in arg for arg in mvn[0]))
        self.assertEqual(self.run / 'oa-server', mvn[1])
        self.assertIn('--offline', ci[0])
        self.assertIn('--ignore-scripts', ci[0])
        self.assertEqual(['npm', 'run', 'build'], web[0])
        self.assertEqual(['node', '--test', *sorted({'tests/new-suite.test.mjs'} | {
            f'tests/{name}' for name in runner.REQUIRED_WEB_TESTS
        })], web_tests[0])
        self.assertEqual(self.run / 'web', web_tests[1])
        self.assertTrue((self.run / 'web/tests/pm01-session.test.mjs').is_file())
        self.assertTrue((self.run / 'web/tests/pm01-web-session.test.mjs').is_file())
        self.assertEqual('true', web[2]['npm_config_offline'])
        self.assertEqual('2', web[2]['RAYON_NUM_THREADS'])
        self.assertEqual('2', web[2]['UV_THREADPOOL_SIZE'])
        self.assertNotIn('NPM_TOKEN', ci[2])
        self.assertNotIn('MAVEN_ARGS', mvn[2])
        self.assertTrue((self.run / 'm2/fixture.jar').exists())

    def test_missing_required_web_suite_fails_before_child_commands(self):
        copy_tree = runner.copy_tree

        def omit_required_suite(source, target, excluded=()):
            if target == self.run / 'web/tests':
                excluded = (*excluded, 'pm01-page.test.mjs')
            copy_tree(source, target, excluded)

        with patch.object(runner.shutil, 'which', return_value='/fixture/command'), \
             patch.object(runner, 'copy_tree', side_effect=omit_required_suite), \
             patch.object(runner, 'call') as call, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, runner.main(self.args))
            call.assert_not_called()

    def test_child_failure_is_not_reported_as_pass(self):
        with patch.object(runner.shutil, 'which', return_value='/fixture/command'), \
             patch.object(runner, 'call', side_effect=subprocess.CalledProcessError(1, ['mvn'])) as call, \
             contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, runner.main(self.args))
        call.assert_called_once()
        self.assertNotIn('PASS', out.getvalue())
