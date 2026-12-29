import hashlib,importlib.util,io,tarfile,tempfile,unittest
from pathlib import Path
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
  a=self.archive('ok.tar',[('dir/a','f')]);out=self.root/'out';out.mkdir();m.unpack_tar(a,out)
  self.assertEqual((out/'dir/a').read_bytes(),b'abc')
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
