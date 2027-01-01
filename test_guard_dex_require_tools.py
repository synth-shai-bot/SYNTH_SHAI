"""Regression tests for SHAI_REQUIRE_GUARD_DEX_TOOLS in test_guard_routing_bootstrap.py.

Jupiter (Grok Bot), guard-dex skip audit: the routing bootstrap tests skip when the pinned dexdump
cannot be resolved, so a CI run could pass with those tests skipped. With SHAI_REQUIRE_GUARD_DEX_TOOLS=1
that skip becomes a failure naming the tool and the paths checked. These tests run one routing test per
skip site in a subprocess against a scratch SDK that has no dexdump, with the flag set and unset.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
FLAG = "SHAI_REQUIRE_GUARD_DEX_TOOLS"
SKIP_TEXT = "no pinned dexdump is available from ANDROID_HOME or ANDROID_SDK_ROOT"
FAIL_TEXT = FLAG + "=1 but no pinned dexdump"
# One routing test per pinned-dexdump skip site: the fake-dexdump test, the compiled bytecode setUp,
# and the real voice fixture bytecode test.
SITES = (
    "test_guard_routing_bootstrap.TrustedRoutingBootstrapTest.test_fake_dexdump_argument_is_ignored",
    "test_guard_routing_bootstrap.BytecodeRoutingTest.test_bytecode_sink_type_reports_string_overload",
    "test_guard_routing_bootstrap.RealVoiceApkBytecodeTest.test_honest_real_voice_apk_passes_bytecode_check",
)


def run_sites(sdk, flag, sites=SITES):
    env = dict(os.environ)
    env.pop(FLAG, None)
    env.pop("ANDROID_SDK_ROOT", None)
    if sdk is None:
        env.pop("ANDROID_HOME", None)
    else:
        env["ANDROID_HOME"] = str(sdk)
    if flag is not None:
        env[FLAG] = flag
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", *sites], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=600)


def outcomes(r):
    """The '... ok' / '... skipped ...' / '... FAIL' result of each test, from unittest -v output."""
    out = r.stdout + r.stderr
    return [line for line in out.splitlines() if line.startswith("test_") and " ... " in line]


class RequireGuardDexToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="require-dex-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.no_dexdump = self.tmp / "sdk"
        (self.no_dexdump / "build-tools" / "35.0.0").mkdir(parents=True)

    def assert_all_skipped(self, r):
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, out)
        lines = outcomes(r)
        self.assertEqual(len(lines), len(SITES), out)
        for line in lines:
            self.assertIn("skipped", line, out)
        self.assertIn(SKIP_TEXT, out)
        self.assertNotIn(FAIL_TEXT, out)

    def assert_all_failed_naming_dexdump(self, r, *paths):
        out = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0, out)
        lines = outcomes(r)
        self.assertEqual(len(lines), len(SITES), out)
        for line in lines:
            self.assertTrue(line.endswith("FAIL"), out)
        self.assertIn("FAILED (failures=%d)" % len(SITES), out)
        self.assertEqual(out.count("AssertionError: " + FAIL_TEXT), len(SITES), out)
        self.assertIn("build-tools/35.0.0/dexdump", out)
        for p in paths:
            self.assertIn(str(p), out)

    def test_flag_unset_and_dexdump_missing_still_skips(self):
        self.assert_all_skipped(run_sites(self.no_dexdump, None))

    def test_flag_not_1_and_dexdump_missing_still_skips(self):
        self.assert_all_skipped(run_sites(self.no_dexdump, "0"))

    def test_flag_set_and_dexdump_missing_fails(self):
        self.assert_all_failed_naming_dexdump(run_sites(self.no_dexdump, "1"),
                                              self.no_dexdump / "build-tools/35.0.0/dexdump")

    def test_flag_set_and_no_sdk_configured_fails_and_says_so(self):
        self.assert_all_failed_naming_dexdump(run_sites(None, "1"), "ANDROID_HOME and ANDROID_SDK_ROOT are unset")

    def test_flag_set_and_pinned_dexdump_present_does_not_fail_for_the_tool(self):
        sys.path.insert(0, str(ROOT))
        import test_guard_routing_bootstrap as boot
        if not boot.pinned_dexdump_available():
            boot.require_pinned_dexdump(self)
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        # The fake-dexdump test needs the pinned dexdump and a local APK fixture.
        r = run_sites(sdk, "1", sites=SITES[:1])
        out = r.stdout + r.stderr
        self.assertNotIn(FAIL_TEXT, out)
        lines = outcomes(r)
        self.assertEqual(len(lines), 1, out)
        if r.returncode == 0:
            self.assertTrue(lines[0].endswith("ok"), out)
        else:
            # The only acceptable strict failure here is a missing APK fixture, named explicitly.
            self.assertEqual(r.returncode, 1, out)
            self.assertTrue(lines[0].endswith("FAIL"), out)
            self.assertIn("FAILED (failures=1)", out)
            self.assertEqual(out.count("AssertionError: " + FLAG + "=1 but honest voice apk is not available"), 1, out)


    def run_without_fixed_compilation_tools(self, sdk):
        # Simulate a machine without the fixed compilation tools, independently of this host.
        missing = self.tmp / "missing-tools"
        code = (
            "import pathlib, sys, unittest\n"
            "import test_guard_routing_bootstrap as boot\n"
            "for cls in (boot.BytecodeRoutingTest, boot.RealVoiceApkBytecodeTest):\n"
            "    for name in ('KOTLINC', 'D8', 'DEXDUMP', 'ANDROID'):\n"
            "        if hasattr(cls, name):\n"
            "            setattr(cls, name, pathlib.Path(%r) / name)\n"
            "unittest.main(module=None, argv=['unittest', '-v', *sys.argv[1:]])\n"
        ) % str(missing)
        results = {}
        for flag in (None, "1"):
            env = dict(os.environ)
            env.pop(FLAG, None)
            env.pop("ANDROID_SDK_ROOT", None)
            if sdk is None:
                env.pop("ANDROID_HOME", None)
            else:
                env["ANDROID_HOME"] = str(sdk)
            if flag is not None:
                env[FLAG] = flag
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            results[flag] = subprocess.run(
                [sys.executable, "-B", "-c", code, *SITES[1:]], cwd=ROOT, env=env,
                capture_output=True, text=True, timeout=600)
        return missing, results

    def test_missing_fixed_compilation_tools_respect_the_flag(self):
        missing, results = self.run_without_fixed_compilation_tools(self.no_dexdump)
        for flag, r in results.items():
            out = r.stdout + r.stderr
            lines = outcomes(r)
            with self.subTest(flag=flag):
                self.assertEqual(len(lines), 2, out)
                if flag is None:
                    self.assertEqual(r.returncode, 0, out)
                    self.assertIn("skipped 'kotlinc, d8 or dexdump is not installed'", lines[0], out)
                    self.assertIn("skipped 'kotlinc, d8, dexdump or android.jar is not installed'", lines[1], out)
                else:
                    self.assertEqual(r.returncode, 1, out)
                    self.assertTrue(all(line.endswith("FAIL") for line in lines), out)
                    self.assertEqual(out.count("AssertionError: " + FAIL_TEXT), 2, out)

        # With a pinned dexdump available, strict mode must still reject missing compilation tools.
        sys.path.insert(0, str(ROOT))
        import test_guard_routing_bootstrap as boot
        from unittest import mock
        for cls in (boot.BytecodeRoutingTest, boot.RealVoiceApkBytecodeTest):
            names = ("KOTLINC", "D8", "DEXDUMP", "ANDROID") if cls is boot.RealVoiceApkBytecodeTest else ("KOTLINC", "D8", "DEXDUMP")
            tools = tuple(missing / name for name in names)
            message = "compilation tools missing"
            for required in (False, True):
                with self.subTest(cls=cls.__name__, required=required):
                    case = cls("test_bytecode_sink_type_reports_string_overload" if cls is boot.BytecodeRoutingTest
                               else "test_honest_real_voice_apk_passes_bytecode_check")
                    with mock.patch.object(boot, "REQUIRE_GUARD_DEX_TOOLS", required), \
                         mock.patch.object(boot, "pinned_dexdump_available", return_value=True):
                        caught = None
                        try:
                            boot.require_routing_tools(case, tools, message)
                        except (AssertionError, unittest.SkipTest) as exc:
                            caught = exc
                    expected = AssertionError if required else unittest.SkipTest
                    if not isinstance(caught, expected):
                        self.fail("expected %s, got %r" % (expected.__name__, caught))
                    if required:
                        self.assertEqual(
                            str(caught),
                            "SHAI_REQUIRE_GUARD_DEX_TOOLS=1 but compilation tools missing; checked: "
                            + ", ".join(str(path) for path in tools))
                    else:
                        self.assertEqual(str(caught), message)


if __name__ == "__main__":
    unittest.main()
