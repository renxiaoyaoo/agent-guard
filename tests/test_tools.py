import importlib.util, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def load_sandbox():
    spec = importlib.util.spec_from_file_location(
        "sandbox_shell", ROOT / "tools" / "sandbox-shell.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class SandboxConfigTest(unittest.TestCase):
    def test_missing_required_keys_fail_closed(self):
        mod = load_sandbox()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sandbox.json"
            p.write_text(json.dumps({"shared_dir": d}))
            with self.assertRaises(SystemExit) as ctx:
                mod.load_config(str(p))
            self.assertIn("audit_root", str(ctx.exception))

    def test_full_config_loads(self):
        mod = load_sandbox()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sandbox.json"
            p.write_text(json.dumps({"shared_dir": d, "audit_root": d}))
            cfg = mod.load_config(str(p))
            self.assertEqual(cfg["shared_dir"], d)

    def test_unreadable_config_fail_closed(self):
        mod = load_sandbox()
        with self.assertRaises(SystemExit):
            mod.load_config("/nonexistent/sandbox.json")

class RegisterKeyTest(unittest.TestCase):
    def test_idempotent_registration(self):
        with tempfile.TemporaryDirectory() as d:
            key = Path(d) / "id.pub"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "",
                            "-f", str(Path(d) / "id")], check=True,
                           capture_output=True)
            target = Path(d) / "authorized_keys"
            script = str(ROOT / "tools" / "register-agent-key.sh")
            subprocess.run(["sh", script, str(key), str(target)], check=True)
            subprocess.run(["sh", script, str(key), str(target)], check=True)
            self.assertEqual(len(target.read_text().strip().splitlines()), 1)
            self.assertEqual(oct(target.stat().st_mode)[-3:], "600")

if __name__ == "__main__":
    unittest.main()
