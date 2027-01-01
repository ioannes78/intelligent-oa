import hashlib,importlib.util,io,json,stat,tarfile,tempfile,unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
SCRIPT=Path(__file__).resolve().parents[2]/'scripts/recovery/recover.py'
spec=importlib.util.spec_from_file_location('recover',SCRIPT)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class RecoveryTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)
 def test_match_mismatch_missing(self):
  p=self.root/'x';p.write_bytes(b'a');r=[dict(group='test',path='x',algorithm='sha256',digest=hashlib.sha256(b'a').hexdigest())]
  self.assertEqual(m.verify(self.root,r)[0]['status'],'MATCH')
  p.write_bytes(b'b');self.assertEqual(m.verify(self.root,r)[0]['status'],'MISMATCH')
  p.unlink();self.assertEqual(m.verify(self.root,r)[0]['status'],'MISSING')
 def test_verify_summary_reports_only_failed_records(self):
  records=[dict(group='test',path=name,algorithm='sha256',digest=hashlib.sha256(b'a').hexdigest())
           for name in ('present','missing')]
  (self.root/'present').write_bytes(b'a')
  for flags,exit_code,failed in ((['--summary'],2,True),([],2,True),(['--summary'],0,False)):
   if not failed:(self.root/'missing').write_bytes(b'a')
   out=io.StringIO()
   with patch.object(m,'items',return_value=records), patch('sys.argv',['recover.py','verify','--source',str(self.root),*flags]), redirect_stdout(out):
    self.assertEqual(exit_code,m.main())
   result=json.loads(out.getvalue())
   self.assertEqual(2,result['count'])
   if flags:
    self.assertNotIn('records',result)
    self.assertEqual(1 if failed else 2,result['matched'])
    self.assertEqual(['missing'] if failed else [],[r['path'] for r in result['failures']])
   else:self.assertEqual(2,len(result['records']))
 def test_traversal(self):
  with self.assertRaises(ValueError):m.safe_file(self.root,'../x')
 def test_symlink(self):
  p=self.root/'a';p.write_text('a');(self.root/'b').symlink_to(p)
  with self.assertRaises(ValueError):m.safe_file(self.root,'b')
 def archive(self,name,entries):
  f=self.root/name
  with tarfile.open(f,'w') as t:
   for label,kind in entries:
    z=tarfile.TarInfo(label)
    if kind=='f':z.size=3;t.addfile(z,io.BytesIO(b'abc'))
    else:z.type=tarfile.SYMTYPE;z.linkname='/etc/passwd';t.addfile(z)
  return f
 def test_regular_extract(self):
  a=self.archive('ok.tar',[('dir/a','f')]);out=self.root/'out';out.mkdir(mode=0o700)
  m.unpack_tar(a,out,build_tools_only=True)
  self.assertEqual((out/'dir/a').read_bytes(),b'abc')
 def test_tool_filter_strips_privileges_and_preserves_owner_execute(self):
  a=self.root/'mode.tar';out=self.root/'out';out.mkdir(mode=0o700)
  with tarfile.open(a,'w') as t:
   z=tarfile.TarInfo('bin/tool');z.mode=0o7777;z.size=1;z.uid=1;z.gid=1
   t.addfile(z,io.BytesIO(b'x'))
  with patch.object(m,'hasattr',return_value=False,create=True):
   m.unpack_tar(a,out,build_tools_only=True)
  self.assertEqual(stat.S_IMODE((out/'bin/tool').stat().st_mode),0o700)
  self.assertEqual((out/'bin/tool').stat().st_uid,out.stat().st_uid)
 def test_tool_filter_rejects_overwrite_and_archive_regular_parent(self):
  a=self.archive('ok.tar',[('dir/a','f')]);out=self.root/'out';out.mkdir(mode=0o700)
  (out/'dir').mkdir();(out/'dir/a').write_bytes(b'unchanged')
  with patch.object(m,'hasattr',return_value=False,create=True):
   with self.assertRaises(FileExistsError):m.unpack_tar(a,out,build_tools_only=True)
   self.assertEqual((out/'dir/a').read_bytes(),b'unchanged')
   bad=self.archive('bad.tar',[('parent','f'),('parent/child','f')])
   with self.assertRaises(ValueError):m.unpack_tar(bad,out,build_tools_only=True)
   self.assertFalse((out/'parent').exists())
 def test_tool_filter_rejects_nonprivate_staging_and_symlink_parent(self):
  a=self.archive('ok.tar',[('dir/a','f')]);out=self.root/'out';out.mkdir(mode=0o755)
  out.chmod(0o755)
  with patch.object(m,'hasattr',return_value=False,create=True):
   with self.assertRaises(ValueError):m.unpack_tar(a,out,build_tools_only=True)
   out.chmod(0o700)
   outside=self.root/'outside';outside.mkdir();(out/'dir').symlink_to(outside)
   with self.assertRaises(ValueError):m.unpack_tar(a,out,build_tools_only=True)
   self.assertFalse((outside/'a').exists())
 def test_reject_symlink_tar(self):
  a=self.archive('bad.tar',[('bad','s')]);out=self.root/'out';out.mkdir()
  with self.assertRaises(ValueError):m.unpack_tar(a,out)
 def test_reject_traversal_tar(self):
  a=self.archive('bad.tar',[('../bad','f')]);out=self.root/'out';out.mkdir()
  with self.assertRaises(ValueError):m.unpack_tar(a,out)
 def test_reject_duplicate(self):
  a=self.archive('bad.tar',[('a','f'),('a','f')]);out=self.root/'out';out.mkdir()
  with self.assertRaises(ValueError):m.unpack_tar(a,out)
if __name__=='__main__':unittest.main()
