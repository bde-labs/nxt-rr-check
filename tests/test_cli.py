import hashlib
import io
import os
import stat
from pathlib import Path
import random
import subprocess
import sys
import unittest
from unittest import mock

from nxt_rr_check.cli import main, parse

ROOT = Path(__file__).resolve().parent.parent
CLEAN = 'nxt next.sample.test. A MX SIG NXT'


def run(*args, module='nxt_rr_check', env=None):
    return subprocess.run([sys.executable, '-B', '-m', module, *map(str, args)], cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)


def scan_script():
    source = (ROOT / 'check').read_text()
    return source.split("python3 -B - <<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]


def run_scan(tree, contents, links):
    """Run the check-script walk. `tree` maps a directory to (dir names, file names)."""
    real_open = open

    def walk(top='.', followlinks=False):
        dirs, files = tree[top]
        dirs = list(dirs)
        yield top, dirs, list(files)
        for name in list(dirs):
            child = os.path.join(top, name)
            if child in tree:
                yield from walk(child, followlinks=followlinks)

    def fake_open(path, mode='r', *args, **kwargs):
        if path in contents:
            return io.BytesIO(contents[path])
        return real_open(path, mode, *args, **kwargs)

    try:
        with mock.patch('os.walk', walk), \
             mock.patch('os.path.islink', lambda path: path in links), \
             mock.patch('os.path.isdir', lambda path: path in tree), \
             mock.patch('builtins.open', fake_open), \
             mock.patch('sys.stderr', new_callable=io.StringIO):
            exec(compile(scan_script(), 'check', 'exec'), {'__name__': '__scan__'})
    except SystemExit as exc:
        return exc.code
    return 0


class TestCLI(unittest.TestCase):
    def test_help_columns(self):
        outputs = []
        for columns in ('40', '80'):
            env = {'COLUMNS': columns}
            result = run('--help', env=env)
            self.assertEqual(result.returncode, 0)
            outputs.append(b' '.join(result.stdout.split()))
        self.assertEqual(outputs[0], outputs[1])
        self.assertIn(b'nxt-rr-check', outputs[0])

    def test_version(self):
        result = run('--version')
        self.assertEqual((result.returncode, result.stdout), (0, b'nxt-rr-check 0.1.0\n'))

    def test_help_with_path_is_usage(self):
        result = run('--help', 'missing')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assert_no_open('--help', 'missing')

    def assert_no_open(self, *args):
        with mock.patch('sys.argv', ['nxt-rr-check', *args]), \
             mock.patch('nxt_rr_check.cli.os.lstat') as lstat, \
             mock.patch('builtins.open') as opened, \
             mock.patch('sys.stderr', new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as raised:
                main()
            self.assertEqual(raised.exception.code, 2)
        lstat.assert_not_called()
        opened.assert_not_called()

    def test_no_file_argument(self):
        self.assertEqual(run().returncode, 2)

    def test_unknown_flag(self):
        for flag in ('--nope', '--ver', '--he'):
            with self.subTest(flag=flag):
                result = run(flag)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b'')
                self.assertTrue(result.stderr.startswith(b'usage:'))

    def test_dash_is_usage(self):
        self.assertEqual(run('-').returncode, 2)

    def test_usage_newline_escaped(self):
        result = run('file\nname')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(len(result.stderr.splitlines()), 1)
        self.assertEqual(result.stdout, b'')
        self.assert_no_open('file\nname')

    def test_module_package(self):
        self.assertEqual(run('samples/clean.txt').returncode, 0)

    def test_module_cli(self):
        self.assertEqual(run('samples/clean.txt', module='nxt_rr_check.cli').returncode, 0)

    def test_clean_sample(self):
        result = run('samples/clean.txt')
        self.assertEqual((result.returncode, result.stdout), (0, (CLEAN + '\n').encode()))
        self.assertEqual(hashlib.md5(result.stdout).hexdigest(), 'ecc7d0aaf7bd8acd398d5ed5a659ab4a')

    def test_failing_sample(self):
        result = run('samples/failing.txt')
        self.assertEqual((result.returncode, result.stdout), (1, b'error bitmap-ambiguous\n'))
        self.assertEqual(hashlib.md5(result.stdout).hexdigest(), 'a35f031f71453891eeb16c1ff5819c8a')

    def test_symlink(self):
        info = mock.Mock(st_mode=stat.S_IFLNK)
        with mock.patch('sys.argv', ['nxt-rr-check', 'link']), \
             mock.patch('nxt_rr_check.cli.os.lstat', return_value=info), \
             mock.patch('builtins.open') as opened, \
             mock.patch('sys.stdout', new_callable=io.StringIO) as output:
            self.assertEqual(main(), 1)
        opened.assert_not_called()
        self.assertEqual(output.getvalue(), 'symlink: link\n')

    def test_directory(self):
        result = run(ROOT)
        self.assertEqual((result.returncode, result.stdout), (1, b'error directory\n'))

    def test_missing_file(self):
        result = run(ROOT / 'missing-file-for-test')
        self.assertEqual((result.returncode, result.stdout), (1, b'error unreadable\n'))

    def test_cap_4096(self):
        self.assert_file(b'A' * 4096, 'error bad-name\n')

    def test_too_large(self):
        self.assert_file(b'A' * 4097, 'error too-large\n')

    def assert_file(self, content, expected):
        info = mock.Mock(st_mode=stat.S_IFREG)
        with mock.patch('sys.argv', ['nxt-rr-check', 'line']), \
             mock.patch('nxt_rr_check.cli.os.lstat', return_value=info), \
             mock.patch('builtins.open', return_value=io.BytesIO(content)) as opened, \
             mock.patch('sys.stdout', new_callable=io.StringIO) as output:
            code = main()
        opened.assert_called_once_with('line', 'rb')
        self.assertEqual(output.getvalue(), expected)
        self.assertEqual(code, 0 if not expected.startswith('error ') else 1)

    def test_fuzz_parser(self):
        rng = random.Random(12345)
        alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \t.;()\\*_'
        for _ in range(200):
            data = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(200))).encode()
            result = parse(data)
            self.assertEqual(len((result + '\n').splitlines()), 1)

    def test_tree_check_git(self):
        self.assertEqual(run_scan({'.': ([], [])}, {}, set()), 0)

        skipped = {
            '.': (['.git'], ['keep.txt']),
            os.path.join('.', '.git'): ([], ['ignored']),
        }
        nul_inside = {os.path.join('.', '.git', 'ignored'): b'\0', os.path.join('.', 'keep.txt'): b'ok'}
        self.assertEqual(run_scan(skipped, nul_inside, set()), 0)

        linked = {'.': (['.git'], [])}
        self.assertEqual(run_scan(linked, {}, {os.path.join('.', '.git')}), 1)

        regular = {'.': ([], ['.git'])}
        git_path = os.path.join('.', '.git')
        self.assertEqual(run_scan(regular, {git_path: b'gitdir: text\n'}, set()), 0)
        self.assertEqual(run_scan(regular, {git_path: b'\0'}, set()), 1)


CASES = {
    'missing_dot': ('next.sample.test A MX SIG NXT', 'nxt next.sample.test A MX SIG NXT'),
    'sorted_order': ('next.sample.test. NS KEY SOA NXT', 'nxt next.sample.test. NS SOA KEY NXT'),
    'repeat': ('next.sample.test. A A NXT', 'nxt next.sample.test. A NXT'),
    'case': ('next.sample.test. a mx sig nxt', CLEAN),
    'only_nxt': ('next.sample.test. NXT', 'nxt next.sample.test. NXT'),
    'spf_order': ('next.sample.test. SPF NXT', 'nxt next.sample.test. NXT SPF'),
    'eui64_order': ('next.sample.test. EUI64 NXT', 'nxt next.sample.test. NXT EUI64'),
    'nsap_ptr_case': ('next.sample.test. nsap-ptr NXT', 'nxt next.sample.test. NSAP-PTR NXT'),
    'integer_matches_mnemonics': ('next.sample.test. 1073807490', CLEAN),
    'leading_zeros': ('next.sample.test. 0001073807490', CLEAN),
    'integer_ns_soa_key': ('next.sample.test. 570425410', 'nxt next.sample.test. NS SOA KEY NXT'),
    'integer_a_nxt': ('next.sample.test. 1073741826', 'nxt next.sample.test. A NXT'),
    'unassigned_71': ('next.sample.test. 1180591622916434558977', 'nxt next.sample.test. A NXT 71'),
    'type_127': ('next.sample.test. 85070591888690940894372327045029953537', 'nxt next.sample.test. A NXT 127'),
    'integer_2': ('next.sample.test. 2', 'error bitmap-ambiguous'),
    'integer_0': ('next.sample.test. 0', 'error bitmap-ambiguous'),
    'integer_00': ('next.sample.test. 00', 'error bitmap-ambiguous'),
    'forty_digits': ('next.sample.test. ' + '9' * 40, 'error type-above-127'),
    'two_pow_128': ('next.sample.test. 340282366920938463463374607431768211456', 'error type-above-127'),
    'all_ones': ('next.sample.test. 340282366920938463463374607431768211455', 'error other-bitmap-format'),
    'high_bit': ('next.sample.test. 2147483650', 'error other-bitmap-format'),
    'trailing_zero': ('next.sample.test. 274894717440', 'error trailing-zero'),
    'nxt_bit_off': ('next.sample.test. 1073741952', 'error nxt-bit-off'),
    'nxt_missing': ('next.sample.test. A MX SIG', 'error nxt-missing'),
    'type_token': ('next.sample.test. TYPE30', 'error bad-type'),
    'nxname': ('next.sample.test. NXNAME', 'error bad-type'),
    'bad_word_before_missing': ('next.sample.test. FOO', 'error bad-type'),
    'mixed': ('next.sample.test. 1073807490 NXT', 'error bad-bitmap'),
    'two_integers': ('next.sample.test. 1 2', 'error bad-bitmap'),
    'no_map': ('next.sample.test.', 'error bad-bitmap'),
    'empty': ('', 'error bad-line'),
    'comment_only': ('; note', 'error bad-line'),
    'comment_keeps_types': ('next.sample.test. A MX SIG NXT ; extra', CLEAN),
    'semicolon_inside_token': ('next.sample.test. NX;T', 'error bad-type'),
    'parentheses': ('next.sample.test. (A NXT)', 'error bad-line'),
    'parentheses_in_comment': ('next.sample.test. NXT ; (note)', 'error bad-line'),
    'cr': ('next.sample.test. NXT' + chr(13), 'error bad-line'),
    'second_line': ('a NXT' + chr(10) + 'b NXT' + chr(10), 'error bad-line'),
    'no_trailing_lf': ('next.sample.test. A MX SIG NXT', CLEAN),
    'tab': ('next.sample.test.' + chr(9) + 'NXT' + chr(9) + 'A', 'nxt next.sample.test. A NXT'),
    'vertical_tab_in_name': ('next.sample.test.' + chr(11) + 'NXT', 'error bad-name'),
    'vertical_tab_in_type': ('next.sample.test. A' + chr(11) + 'NXT', 'error bad-type'),
    'backslash': ('next\\' + '.sample.test. NXT', 'error bad-name'),
    'empty_label': ('next..sample.test. NXT', 'error bad-name'),
    'star_label': ('*.sample.test. A NXT', 'nxt *.sample.test. A NXT'),
    'star_only': ('* NXT', 'nxt * NXT'),
    'star_glued': ('a*.sample.test. NXT', 'error bad-name'),
    'hyphen_start': ('-next.sample.test. NXT', 'error bad-name'),
    'hyphen_end': ('next-.sample.test. NXT', 'error bad-name'),
    'double_hyphen': ('ab--cd.sample.test. NXT', 'nxt ab--cd.sample.test. NXT'),
    'leading_digit': ('1next.sample.test. NXT', 'nxt 1next.sample.test. NXT'),
    'root': ('. NXT', 'nxt . NXT'),
    'underscore': ('next_name.sample.test. NXT', 'error bad-name'),
    'label_63': ('a' * 63 + '.sample.test. NXT', 'nxt ' + 'a' * 63 + '.sample.test. NXT'),
    'label_64': ('a' * 64 + '. NXT', 'error bad-name'),
    'wire_too_long': ('.'.join(['a' * 63] * 4) + '. NXT', 'error bad-name'),
    'nul': (b'next. NXT' + bytes([0]), 'error bad-line'),
    'non_ascii': (b'next. NXT' + bytes([255]), 'error bad-line'),
}


def make_test(data, expected):
    def test(self):
        encoded = data.encode('ascii') if isinstance(data, str) else data
        self.assert_file(encoded, expected + '\n')
    return test


for name, case in CASES.items():
    setattr(TestCLI, 'test_' + name, make_test(*case))
