"""Rootless OCI smoke with a synthetic single-binary bundle; not full compose."""
from pathlib import Path
import os,sys,tempfile,json,subprocess,shutil,uuid
root=Path(__file__).resolve().parents[3];lab=root.parent/'oa-stage02c-tools/ocr-oci-lab'
runc=lab/'install/usr/sbin/runc';busybox=lab/'install/usr/bin/busybox'
with tempfile.TemporaryDirectory(prefix='oci-',dir=lab) as t:
    t=Path(t);bundle=t/'bundle';bundle.mkdir();state=t/'state';state.mkdir(mode=0o700)
    (bundle/'rootfs/bin').mkdir(parents=True);shutil.copy2(busybox,bundle/'rootfs/bin/busybox')
    cmd=[str(runc),'--root',str(state),'--rootless','true']
    subprocess.run(cmd+['spec','--rootless'],check=True,cwd=bundle,timeout=10)
    p=bundle/'config.json';d=json.loads(p.read_text())
    d['process']['terminal']=False;d['process']['args']=['/bin/busybox','echo','OA-OCI-SYNTHETIC'];d['process']['cwd']='/'
    d['process']['noNewPrivileges']=True
    for k in d['process']['capabilities']:d['process']['capabilities'][k]=[]
    d['root']['readonly']=True
    # Preserve normal rootless namespaces and confinement, no host mounts or network access.
    if not any(x['type']=='network' for x in d['linux']['namespaces']):d['linux']['namespaces'].append({'type':'network'})
    p.write_text(json.dumps(d,indent=2))
    name='oa-probe-'+uuid.uuid4().hex
    # A standard rootless runtime may fail if the enclosing environment denies Unix sockets/mounts.
    try:
        r=subprocess.run(cmd+['run','--bundle',str(bundle),name],capture_output=True,text=True,timeout=20)
        print('OCI runtime result:',r.returncode,flush=True);print(r.stdout,flush=True);print(r.stderr,flush=True)
        if r.returncode==0 and 'OA-OCI-SYNTHETIC' in r.stdout:print('OCI01 rootless isolated busybox: PASS',flush=True)
        else:print('OCI01 BLOCKED; no change to host controls',flush=True);sys.exit(2)
    finally:
        subprocess.run(cmd+['delete','--force',name],capture_output=True,timeout=10)
