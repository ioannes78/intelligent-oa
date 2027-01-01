"""Offline recovery of V8 verified archives; no network, package install or service start."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tarfile
import tempfile
import subprocess

ROOT=Path(__file__).resolve().parents[2]
MANIFEST=ROOT/'docs/project/recovery/artifact-manifest.json'

def safe_file(root, rel):
    p=PurePosixPath(rel)
    if not p.parts or p.is_absolute() or '..' in p.parts or '\\' in rel:
        raise ValueError('unsafe path')
    target=root
    for part in p.parts:
        target=target/part
        if target.is_symlink():
            raise ValueError('symlink input')
    if not target.is_file():
        raise FileNotFoundError(rel)
    return target

def digest(path, algorithm):
    if algorithm not in ('sha256','sha512'):
        raise ValueError('unsupported digest')
    h=hashlib.new(algorithm)
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def items():
    m=json.loads(MANIFEST.read_text())
    if m['schema_version']!=1:raise ValueError('manifest version')
    seen=set()
    for r in m['items']:
        if r['path'] in seen:raise ValueError('duplicate record')
        seen.add(r['path'])
        size={'sha256':64,'sha512':128}.get(r['algorithm'])
        if not size or not re.fullmatch('[0-9a-f]{'+str(size)+'}',r['digest']):raise ValueError('digest format')
    return m['items']

def verify(source, records):
    result=[]
    for r in records:
        try:
            p=safe_file(source,r['path'])
            status='MATCH' if digest(p,r['algorithm'])==r['digest'] else 'MISMATCH'
        except FileNotFoundError:status='MISSING'
        except (ValueError,OSError):status='BLOCKED'
        result.append({'group':r['group'],'path':r['path'],'status':status})
    return result

def unpack_tar(path, target, allow_hardlinks=False, build_tools_only=False):
    # Allow only regular files and directories for build tools. Bound size/members.
    with tarfile.open(path,'r:*') as tf:
        members=tf.getmembers()
        if len(members)>20000 or any(m.size < 0 for m in members) or sum(m.size for m in members)>1024**3:
            raise ValueError('archive limit')
        seen=set()
        regular=set()
        for m in members:
            p=PurePosixPath(m.name)
            if p.is_absolute() or '..' in p.parts or not p.parts or '\\' in m.name or not (m.isfile() or m.isdir() or (allow_hardlinks and m.islnk())):
                raise ValueError('unsafe archive entry')
            if p in seen:raise ValueError('duplicate entry')
            seen.add(p)
            if m.islnk() and PurePosixPath(m.linkname) not in regular:raise ValueError('unsafe hardlink target')
            if m.isfile():regular.add(p)
        if build_tools_only and not allow_hardlinks and not hasattr(tarfile,'data_filter'):
            # Older Python: restore_tools supplies a new, private staging directory.
            # Never use unfiltered extract/extractall. Materialize only plain data,
            # without archive ownership, links, special modes, or file overwrites.
            for m in members:
                if m.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) or m.sparse is not None:
                    raise ValueError('unsupported tool archive entry')
                if any(parent in regular for parent in PurePosixPath(m.name).parents):
                    raise ValueError('non-directory tool archive parent')
            root=target.resolve(strict=True)
            if root.stat().st_uid!=os.geteuid() or stat.S_IMODE(root.stat().st_mode)!=0o700 or target.is_symlink():
                raise ValueError('tool staging must be private')
            for m in members:
                out=root
                parts=PurePosixPath(m.name).parts
                parents=parts if m.isdir() else parts[:-1]
                for part in parents:
                    out=out/part
                    out.mkdir(mode=0o700,exist_ok=True)
                    if not stat.S_ISDIR(out.lstat().st_mode):
                        raise ValueError('unsafe tool staging directory')
                if m.isfile():
                    with tf.extractfile(m) as source, (out/parts[-1]).open('xb') as dest:
                        shutil.copyfileobj(source,dest,1024*1024)
                        os.fchmod(dest.fileno(),0o700 if m.mode & stat.S_IXUSR else 0o600)
        else:
            tf.extractall(target,members=members,filter='data')

def restore_tools(source, dest, records):
    # Completely new destination. Verify first, then staged atomic rename.
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():raise ValueError('destination must not exist')
    chosen=[r for r in records if r['group'] in ('jdk','maven')]
    if len(chosen)!=2 or any(x['status']!='MATCH' for x in verify(source,chosen)):
        raise ValueError('build archives not verified')
    with tempfile.TemporaryDirectory(prefix='oa-restore-',dir=dest.parent) as d:
        stage=Path(d)/'build-tools';stage.mkdir(mode=0o700)
        for r in chosen:
            p=safe_file(source,r['path'])
            # Copy into private staging before second digest + extraction to avoid TOCTOU.
            copy=Path(d)/p.name;shutil.copyfile(p,copy)
            if digest(copy,r['algorithm'])!=r['digest']:raise ValueError('copy mismatch')
            unpack_tar(copy,stage,build_tools_only=True)
        java=stage/'amazon-corretto-21.0.13.1.2-linux-x64/bin/javac'
        mvn=stage/'apache-maven-3.10.3/bin/mvn'
        if not all(x.is_file() and os.access(x,os.X_OK) for x in (java,mvn)):raise ValueError('tool layout')
        stage.rename(dest)
    return {'status':'RESTORED','groups':['jdk','maven'],'scope':'archive verification and unpack only; no software run'}

def restore_services(source, dest, records):
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():raise ValueError('destination must not exist')
    chosen=[r for r in records if r['group'] not in ('jdk','maven')]
    if not chosen or any(x['status']!='MATCH' for x in verify(source,chosen)):
        raise ValueError('service archives not verified')
    dpkg=shutil.which('dpkg-deb')
    if not dpkg:raise ValueError('dpkg-deb required; Linux Debian candidate only')
    with tempfile.TemporaryDirectory(prefix='oa-services-',dir=dest.parent) as d:
        stage=Path(d)/'services';stage.mkdir()
        copies=Path(d)/'archives';copies.mkdir()
        for r in chosen:
            p=safe_file(source,r['path']);copy=copies/p.name
            if copy.exists():raise ValueError('duplicate artifact filename')
            shutil.copyfile(p,copy)
            if digest(copy,r['algorithm'])!=r['digest']:raise ValueError('copy mismatch')
            target=stage/r['group'];target.mkdir(exist_ok=True)
            if copy.name.endswith('.deb'):
                # Extraction only. Never call dpkg -i, apt, or maintainer scripts.
                subprocess.run([dpkg,'-x',str(copy),str(target)],check=True,timeout=120,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            elif copy.name.endswith(('.tar.gz','.tar.xz')):
                unpack_tar(copy,target,allow_hardlinks=(r['group']=='rabbitmq'))
            elif copy.name.endswith('.whl'):
                wheel=target/'wheels';wheel.mkdir(exist_ok=True);shutil.copyfile(copy,wheel/copy.name)
            else:raise ValueError('unsupported artifact')
        expected=('postgresql/usr/lib/postgresql/17/bin/postgres',
                  'postgresql/usr/lib/postgresql/17/lib/vector.so',
                  'keycloak/keycloak-26.8.4/bin/kc.sh',
                  'rabbitmq/rabbitmq_server-4.4.2/sbin/rabbitmq-server',
                  'seaweedfs/weed','ocr-oci/usr/sbin/runc')
        if not all((stage/x).is_file() for x in expected):raise ValueError('service layout')
        stage.rename(dest)
    return {'status':'RESTORED','groups':sorted({r['group'] for r in chosen}),
            'scope':'verified extraction and wheel staging only; no system installation, configuration or services'}
def main():
    p=argparse.ArgumentParser(description=__doc__,
        epilog='Read docs/project/AI-ENGINEERING.md and docs/project/ENVIRONMENT.md before recovery.')
    p.add_argument('command',choices=['verify','restore-tools','restore-services'])
    p.add_argument('--source',required=True,type=Path)
    p.add_argument('--destination',type=Path)
    p.add_argument('--summary',action='store_true',help='verify: list only counts and failed records')
    a=p.parse_args()
    if a.summary and a.command!='verify':p.error('--summary requires verify')
    try:
        src=a.source.resolve(strict=True)
        if not src.is_dir():raise ValueError('source must be directory')
        records=items()
        if a.command=='verify':
            r=verify(src,records)
            failures=[item for item in r if item['status']!='MATCH']
            result={'status':'BLOCKED' if failures else 'MATCH','count':len(r)}
            if a.summary:
                result.update(matched=len(r)-len(failures),failures=failures)
            else:
                result['records']=r
            print(json.dumps(result,indent=2));return 2 if failures else 0
        if a.destination is None:raise ValueError('destination required')
        dest=a.destination.absolute()
        fn=restore_tools if a.command=='restore-tools' else restore_services
        print(json.dumps(fn(src,dest,records),indent=2));return 0
    except (ValueError,OSError,KeyError,TypeError,tarfile.TarError,subprocess.SubprocessError) as e:
        print(json.dumps({'status':'BLOCKED','reason':type(e).__name__}));return 2
if __name__=='__main__':raise SystemExit(main())
