import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('deploy',ROOT/'deploy.py')
d=importlib.util.module_from_spec(s);s.loader.exec_module(d)

class Deployment(unittest.TestCase):
    def test_file_journal_restores_exact_bytes_and_removes_new_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);old=root/'old';new=root/'new';old.write_bytes(b'original\x00bytes')
            files={str(old):(b'changed',0o600),str(new):(b'added',0o600)}
            with patch.dict(d.G,{'trusted_path':lambda *a,**k:None}),patch.object(d.os,'fchown'):
                d.journal(files,str(root/'journal'),'access')
                for path,(data,mode) in files.items():d.write_file(path,data,mode)
                self.assertEqual(old.read_bytes(),b'changed')
                self.assertEqual(d.restore(str(root/'journal')),'access')
                self.assertEqual(old.read_bytes(),b'original\x00bytes')
                self.assertFalse(new.exists())
    def test_symlink_destination_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'target';target.write_text('safe');link=root/'link';link.symlink_to(target)
            with patch.dict(d.G,{'trusted_path':lambda *a,**k:None}):
                with self.assertRaises(RuntimeError):d.write_file(str(link),b'bad',0o600)
            self.assertEqual(target.read_text(),'safe')
    def test_monitor_plan_does_not_change_system(self):
        c=json.loads((ROOT/'example.json').read_text())
        with patch.object(d,'write_file') as write,patch.object(d,'command') as command:
            files=d.plan(c,'monitor')
            self.assertIn('/etc/audit/rules.d/70-agent-guard.rules',files)
            self.assertNotIn('/etc/ssh/sshd_config',files)
            write.assert_not_called();command.assert_not_called()
    def test_missing_receipts_stop_before_write(self):
        c=json.loads((ROOT/'example.json').read_text())
        c['run_as']=__import__('pwd').getpwuid(os.getuid()).pw_name
        with tempfile.TemporaryDirectory() as directory:
            receipt=Path(directory)/'receipt';receipt.write_text('{}')
            with patch.object(d.os,'geteuid',return_value=0),patch.dict(d.G,{'trusted_path':lambda *a,**k:None}),patch.object(d,'plan',return_value={}),patch.object(d,'journal') as journal:
                with self.assertRaises(RuntimeError):d.apply(c,'access',directory+'/journal',str(receipt))
                journal.assert_not_called()
    def test_audit_rollback_targets_only_reserved_keys(self):
        with patch.object(d,'command') as command:
            d.remove_own_audit_rules()
            self.assertEqual([x.args[0] for x in command.call_args_list],[['/usr/sbin/auditctl','-D','-k','guard_tree'],['/usr/sbin/auditctl','-D','-k','guard_exec']])

if __name__=='__main__':unittest.main()
