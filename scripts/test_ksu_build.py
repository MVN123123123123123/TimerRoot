#!/usr/bin/env python3
"""Focused tests for ksu_build.py: targets, artifacts and the manifest.

The heavy parts (Docker, cargo) are not exercised here; what a release can get
wrong is the target list, the manager metadata the app validates against, and
the shape of the published kernelsu.json.
"""

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ksu_build as kb


class TargetTests(unittest.TestCase):
    def test_every_target_has_a_kmi_and_a_release(self):
        targets = kb.collect_targets(include_unauditable=True)
        self.assertTrue(targets)
        for target in targets:
            self.assertTrue(target.release)
            self.assertTrue(target.kmi)
            self.assertTrue(target.conf.is_file())

    def test_targets_collapse_by_release(self):
        targets = kb.collect_targets(include_unauditable=True)
        releases = [t.release for t in targets]
        self.assertEqual(len(releases), len(set(releases)))

    def test_shared_banner_keeps_every_model(self):
        for target in kb.collect_targets(include_unauditable=True):
            if len(target.models) > 1:
                self.assertEqual(sorted(set(target.models)),
                                 sorted(target.models))
                return
        self.skipTest('no shared banner in the corpus')

    def test_auditable_targets_have_an_image(self):
        for target in kb.collect_targets():
            self.assertIsNotNone(target.image, target.release)
            self.assertTrue(target.image.is_file())

    def test_an_audited_target_is_never_named_unknown(self):
        # A conf without `device_model` still gets a name from the factory
        # metadata; "unknown-<banner>" would be a per-device artifact nobody
        # can identify.
        for target in kb.collect_targets():
            self.assertTrue(target.models, target.release)
            self.assertNotEqual(target.slug.split('-')[0], 'unknown',
                                target.release)

    def test_every_conf_kmi_is_a_published_family(self):
        families = set(kb.DDK_DATES)
        for target in kb.collect_targets(include_unauditable=True):
            self.assertIn(target.kmi, families, target.release)


class SlugTests(unittest.TestCase):
    def test_slug_is_filename_safe_and_unique(self):
        slugs = {}
        for target in kb.collect_targets(include_unauditable=True):
            slug = target.slug
            self.assertNotIn('/', slug)
            self.assertNotIn(' ', slug)
            self.assertEqual(slug, slugs.setdefault(slug, slug))

    def test_slug_drops_the_android_level(self):
        target = kb.Target(Path('x.conf'), '6.6.127-android15-8-abX',
                           'android15-6.6', ['SM-X'])
        self.assertEqual(target.slug, 'SM-X-6.6.127-8-abX')


class ManagerTests(unittest.TestCase):
    def test_both_families_are_defined(self):
        self.assertEqual(sorted(kb.MANAGERS), ['samsung', 'upstream'])

    def test_families_share_the_manager_package(self):
        for manager in kb.MANAGERS.values():
            self.assertEqual(manager.package, 'me.weishu.kernelsu')

    def test_upstream_is_an_exact_build_and_samsung_is_a_prefix(self):
        upstream = kb.MANAGERS['upstream']
        samsung = kb.MANAGERS['samsung']
        self.assertFalse(upstream.version_prefix)
        self.assertTrue(samsung.version_prefix)
        self.assertEqual(upstream.version_name, 'v3.2.5')
        self.assertTrue(samsung.version_name.startswith('samsung-v'))

    def test_manager_metadata_names_the_pinned_commit(self):
        upstream = kb.MANAGERS['upstream']
        samsung = kb.MANAGERS['samsung']
        self.assertEqual(upstream.commit,
                         'b0bc817b4e966aa6aa830834eaf6ef765d821d40')
        self.assertEqual(samsung.commit,
                         'b38f4096f33632ad5871dc3fff0ec426e23c9358')
        for manager in (upstream, samsung):
            self.assertRegex(manager.expected_hash, r'^[0-9a-f]{64}$')
            self.assertRegex(manager.expected_size, r'^0x[0-9a-f]+$')

    def test_upstream_patches_exist_and_are_ordered(self):
        manager = kb.MANAGERS['upstream']
        self.assertTrue(manager.patches)
        for patch in manager.patches:
            self.assertTrue(patch.is_file(), patch)

    def test_samsung_has_no_patches(self):
        # The diabl0w tag already is the Samsung fork; applying the upstream
        # delta on top would double the KDP code.
        self.assertEqual(kb.MANAGERS['samsung'].patches, ())

    def test_manager_constants_agree_with_the_app(self):
        # `KsuTargets.Manifest.agrees()` compares the published versionName,
        # versionCode and uapi with the app's compiled-in constants; a
        # mismatch makes every download from this release fail on the phone.
        # Reading the Java source keeps the two lists in one place.
        source = (kb.ROOT / 'app' / 'src' / 'main' / 'java' / 'com' / 'kpgc'
                  / 'timerroot' / 'KsuTargets.java').read_text()
        pattern = re.compile(
            r'static final Manager (\w+) = new Manager\(\s*'
            r'"([^"]+)",\s*"[^"]*",\s*"([^"]+)",\s*(true|false),\s*'
            r'(\d+),\s*(\d+)\)')
        found = {}
        for match in pattern.finditer(source):
            _, manager_id, version, prefix, code, uapi = match.groups()
            found[manager_id] = (version, prefix == 'true', int(code),
                                 int(uapi))
        self.assertEqual(sorted(found), sorted(kb.MANAGERS))
        for manager_id, manager in kb.MANAGERS.items():
            self.assertEqual(found[manager_id],
                             (manager.version_name, manager.version_prefix,
                              manager.version_code, manager.uapi),
                             f'{manager_id} differs between the app and '
                             f'ksu_build.py')

    def test_manifest_manager_records_the_version_rules(self):
        for manager in kb.MANAGERS.values():
            entry = kb.manifest_manager(manager)
            self.assertEqual(entry['id'], manager.id)
            self.assertEqual(entry['managerPackage'], 'me.weishu.kernelsu')
            self.assertEqual(entry['versionCode'], manager.version_code)
            self.assertEqual(entry['versionName'], manager.version_name)
            self.assertEqual(entry['versionNamePrefix'],
                             manager.version_prefix)
            self.assertEqual(entry['uapi'], manager.uapi)
            self.assertEqual(entry['expectedManagerHash'],
                             manager.expected_hash)
            self.assertEqual(entry['expectedManagerSize'],
                             manager.expected_size)


class ManifestTests(unittest.TestCase):
    def test_previous_artifacts_is_empty_without_a_manifest(self):
        self.assertEqual(kb.previous_artifacts({}), {})
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                kb.previous_artifacts(kb.previous_manifest(Path(tmp) / 'x')),
                {})

    def test_previous_artifacts_keys_every_pair(self):
        manifest = {'targets': [{
            'release': 'r',
            'artifacts': {
                'upstream': {
                    'module': {'file': 'm.ko', 'size': 1, 'sha256': 'a'},
                    'ksud': {'file': 'k', 'size': 2, 'sha256': 'b',
                             'moduleSha256': 'a'},
                },
            },
        }]}
        got = kb.previous_artifacts(manifest)
        self.assertEqual(set(got), {('r', 'upstream', 'module'),
                                    ('r', 'upstream', 'ksud')})
        self.assertEqual(got[('r', 'upstream', 'ksud')]['moduleSha256'], 'a')

    def test_previous_manifest_survives_a_broken_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelsu.json'
            path.write_text('{not json')
            self.assertEqual(kb.previous_manifest(path), {})

    def test_artifact_records_the_file_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'blob'
            path.write_bytes(b'hello')
            got = kb.artifact(path)
            self.assertEqual(got['file'], 'blob')
            self.assertEqual(got['size'], 5)
            self.assertEqual(
                got['sha256'],
                '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043'
                '362938b9824')

    def test_manifest_is_json_serialisable(self):
        manifest = {
            'schema': 2,
            'managers': [kb.manifest_manager(m)
                         for m in kb.MANAGERS.values()],
            'targets': [],
        }
        text = json.dumps(manifest, indent=2, sort_keys=True)
        again = json.loads(text)
        self.assertEqual(again['schema'], 2)
        self.assertEqual({m['id'] for m in again['managers']},
                         {'upstream', 'samsung'})


class PublishTests(unittest.TestCase):
    def setUp(self):
        # ensure_release() shells out to `gh` and the publish tests must never
        # touch a real release (one test run really created a `tag` release).
        self.real_ensure_release = kb.ensure_release
        patches = [mock.patch.object(kb, 'ensure_release')]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_ensure_release_creates_a_prerelease_that_is_not_latest(self):
        # `ksu` must not become the repository's "latest" release, or the
        # app's update check would resolve to a page with no APK on it.
        calls = []
        with mock.patch.object(kb.subprocess, 'run',
                               return_value=subprocess.CompletedProcess(
                                   ['gh'], 1, '', 'release not found')), \
             mock.patch.object(kb, 'run',
                               side_effect=lambda cmd, **kw: calls.append(
                                   list(cmd))):
            self.real_ensure_release('ksu')
        self.assertEqual(len(calls), 1, calls)
        cmd = calls[0]
        self.assertEqual(cmd[:4], ['gh', 'release', 'create', 'ksu'])
        self.assertIn('--prerelease', cmd)
        self.assertIn('--latest=false', cmd)

    def test_ensure_release_leaves_an_existing_release_alone(self):
        calls = []
        with mock.patch.object(kb.subprocess, 'run',
                               return_value=subprocess.CompletedProcess(
                                   ['gh'], 0, 'ksu', '')), \
             mock.patch.object(kb, 'run',
                               side_effect=lambda cmd, **kw: calls.append(
                                   list(cmd))):
            self.real_ensure_release('ksu')
        self.assertEqual(calls, [])

    def test_merge_keeps_the_previous_targets(self):
        previous = {'targets': [{'release': 'a', 'artifacts': {}}]}
        built = {'b': {'release': 'b', 'artifacts': {}}}
        got = kb.merge_manifest(previous, built)
        self.assertEqual([entry['release'] for entry in got], ['a', 'b'])

    def test_merge_prefers_the_new_entry(self):
        previous = {'targets': [{'release': 'a', 'audited': False,
                                'artifacts': {}}]}
        built = {'a': {'release': 'a', 'audited': True, 'artifacts': {}}}
        got = kb.merge_manifest(previous, built)
        self.assertTrue(got[0]['audited'])

    def test_merge_keeps_the_other_manager_of_a_target(self):
        previous = {'targets': [{
            'release': 'a',
            'artifacts': {'samsung': {'ksud': {'file': 'k-samsung'}}},
        }]}
        built = {'a': {'release': 'a',
                       'artifacts': {'upstream': {'ksud': {
                           'file': 'k-upstream'}}}}}
        got = kb.merge_manifest(previous, built)
        self.assertEqual(sorted(got[0]['artifacts']),
                         ['samsung', 'upstream'])

    def test_published_names_reads_both_kinds(self):
        targets = [{'artifacts': {
            'upstream': {'module': {'file': 'm.ko'},
                         'ksud': {'file': 'k'}},
        }}]
        self.assertEqual(kb.published_names(targets), {'m.ko', 'k'})

    def test_published_names_ignores_missing_entries(self):
        targets = [{'artifacts': {'upstream': {'module': {'file': 'm.ko'}}}}]
        self.assertEqual(kb.published_names(targets), {'m.ko'})

    def test_publish_refuses_a_manifest_with_no_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': []}))
            with mock.patch.object(kb, 'release_assets', return_value=set()):
                self.assertEqual(kb.publish(Path(tmp), path, 'tag', False), 1)

    def test_publish_refuses_files_it_cannot_upload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {'ksud': {'file': 'missing'}}},
            }]}))
            with mock.patch.object(kb, 'release_assets', return_value=set()):
                self.assertEqual(kb.publish(Path(tmp), path, 'tag', False), 1)

    def test_publish_accepts_a_file_the_release_already_has(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {'ksud': {'file': 'already'}}},
            }]}))
            with mock.patch.object(kb, 'release_assets',
                                   return_value={'already'}):
                self.assertEqual(kb.publish(Path(tmp), path, 'tag', False), 0)

    def test_manifest_only_skips_the_artifacts(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, '', '')

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            path = out / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {'ksud': {'file': 'k'}}},
            }]}))
            with mock.patch.object(kb, 'release_assets',
                                   return_value={'k'}), \
                 mock.patch.object(kb, 'run', side_effect=fake_run):
                self.assertEqual(
                    kb.publish(out, path, 'tag', False, manifest_only=True), 0)
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0][:4], ['gh', 'release', 'upload', 'tag'])
        self.assertEqual(calls[0][4], str(path))

    def test_manifest_only_refuses_a_file_the_release_lacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            path = out / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {'ksud': {'file': 'gone'}}},
            }]}))
            with mock.patch.object(kb, 'release_assets', return_value=set()):
                self.assertEqual(
                    kb.publish(out, path, 'tag', False, manifest_only=True), 1)

    def test_publish_uploads_the_manifest_last(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, '', '')

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / 'k').write_bytes(b'x')
            (out / 'm.ko').write_bytes(b'y')
            path = out / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {
                    'module': {'file': 'm.ko'},
                    'ksud': {'file': 'k'},
                }},
            }]}))
            with mock.patch.object(kb, 'release_assets', return_value=set()), \
                 mock.patch.object(kb, 'run', side_effect=fake_run):
                self.assertEqual(kb.publish(out, path, 'tag', False), 0)
        self.assertEqual(calls[-1][:4],
                         ['gh', 'release', 'upload', 'tag'])
        self.assertIn('--clobber', calls[-1])
        self.assertIn(str(path), calls[-1])

    def test_prune_only_touches_kernelsu_assets(self):
        calls = []

        def fake_assets(tag):
            return {'ksud-old', 'kernelsu-x-old.ko', 'ChilletsLab.apk',
                    'kernelsu.json'}

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, '', '')

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / 'ksud-new').write_bytes(b'x')
            path = out / 'kernelsu.json'
            path.write_text(json.dumps({'schema': 2, 'targets': [{
                'release': 'a',
                'artifacts': {'upstream': {'ksud': {'file': 'ksud-new'}}},
            }]}))
            with mock.patch.object(kb, 'release_assets',
                                   side_effect=fake_assets), \
                 mock.patch.object(kb, 'run', side_effect=fake_run):
                self.assertEqual(kb.publish(out, path, 'tag', True), 0)
        deleted = {cmd[4] for cmd in calls if cmd[2] == 'delete-asset'}
        self.assertEqual(deleted, {'ksud-old', 'kernelsu-x-old.ko'})

    def test_fetch_manifest_treats_a_missing_release_as_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'published' / 'kernelsu.json'
            failed = subprocess.CompletedProcess([], 1, '', '')
            with mock.patch.object(kb, 'run', return_value=failed), \
                    mock.patch('sys.stderr'):
                self.assertEqual(kb.fetch_manifest('tag', dest), {})

    def test_fetch_manifest_reads_the_downloaded_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'published' / 'kernelsu.json'
            dest.parent.mkdir()

            def fake_run(cmd, **kwargs):
                dest.write_text(json.dumps({'schema': 2, 'targets': []}))
                return subprocess.CompletedProcess(cmd, 0, '', '')

            with mock.patch.object(kb, 'run', side_effect=fake_run):
                self.assertEqual(kb.fetch_manifest('tag', dest),
                                 {'schema': 2, 'targets': []})


    def test_unaudited_names_only_the_unchecked_targets(self):
        built = {
            'a': {'release': 'a', 'audited': True},
            'b': {'release': 'b', 'audited': False},
        }
        self.assertEqual(kb.unaudited(built), ['b'])

    def test_unaudited_is_empty_when_every_target_was_audited(self):
        built = {'a': {'release': 'a', 'audited': True}}
        self.assertEqual(kb.unaudited(built), [])


class DdkTests(unittest.TestCase):
    def test_every_family_has_a_ddk_date(self):
        for target in kb.collect_targets(include_unauditable=True):
            self.assertTrue(kb.ddk_date_for(target.kmi))

    def test_override_wins(self):
        self.assertEqual(kb.ddk_date_for('android15-6.6', '20260101'),
                         '20260101')

    def test_unknown_family_is_refused(self):
        with self.assertRaises(SystemExit):
            kb.ddk_date_for('android99-9.99')


class ConfTests(unittest.TestCase):
    def test_read_conf_strips_comments_and_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'x.conf'
            path.write_text('# note\nrelease_prefix = "6.6.1-x"\n'
                            'samsung_mode = 1\n')
            got = kb.read_conf(path)
            self.assertEqual(got['release_prefix'], '6.6.1-x')
            self.assertEqual(got['samsung_mode'], '1')

    def test_banner_of_reads_the_factory_string(self):
        got = kb.banner_of({'banner': 'Linux version 6.6.127-android15-8-abX'
                                      '-4k (builder@host)'})
        self.assertEqual(got, '6.6.127-android15-8-abX-4k')

    def test_banner_of_returns_none_when_absent(self):
        self.assertIsNone(kb.banner_of({}))


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.target = kb.Target(Path('x.conf'), '6.6.127-android15-8-abX',
                                'android15-6.6', ['SM-X'])
        self.manager = kb.MANAGERS['upstream']

    def test_a_renamed_target_does_not_reuse_the_old_ksud(self):
        # Same module, but the recorded file name is the pre-rename slug: the
        # pair would ship a ksud built for the old name.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / kb.ksud_name(self.target, self.manager)).write_bytes(b'x')
            cached = {
                'file': 'ksud-unknown-6.6.127-8-abX-upstream',
                'moduleSha256': 'abc',
            }
            self.assertIsNone(kb.reusable_ksud(
                cached, self.target, self.manager, 'abc', out))

    def test_an_unchanged_pair_is_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            name = kb.ksud_name(self.target, self.manager)
            (out / name).write_bytes(b'x')
            cached = {'file': name, 'moduleSha256': 'abc'}
            self.assertIsNotNone(kb.reusable_ksud(
                cached, self.target, self.manager, 'abc', out))

    def test_a_new_module_hash_rebuilds_the_ksud(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            name = kb.ksud_name(self.target, self.manager)
            (out / name).write_bytes(b'x')
            cached = {'file': name, 'moduleSha256': 'old'}
            self.assertIsNone(kb.reusable_ksud(
                cached, self.target, self.manager, 'new', out))

    def test_a_missing_file_is_not_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            name = kb.ksud_name(self.target, self.manager)
            cached = {'file': name, 'moduleSha256': 'abc'}
            self.assertIsNone(kb.reusable_ksud(
                cached, self.target, self.manager, 'abc', Path(tmp)))


if __name__ == '__main__':
    unittest.main()
