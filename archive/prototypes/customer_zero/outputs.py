# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Small fixture-only contract for two emitters. Does not accept untrusted inputs."""
from dataclasses import dataclass
from hashlib import sha256
import io, json, os, subprocess, tarfile, zipfile
from author_probe import HERE
@dataclass(frozen=True)
class File:
    name: str
    data: bytes
    mode: int
@dataclass(frozen=True)
class Job:
    name: str
    version: str
    entries: tuple[File,...]

def materialize(folder, mode_by_role):
    # USK already selected and re-verified the exact two-file example or subset.
    # Never infer execution from source bits, filename or the ZIP carrier.
    m=json.loads((folder/'product.bundle.json').read_text())
    if (m["product_id"],m["publisher_id"],m["product_version"],m["target"])!=('org.example.trip','org.example.lab','1.0.0','debian-trixie'):
        raise ValueError("unknown fixture")
    if set(m["allowed_scopes"])!={"machine","portable"}:
        raise ValueError("unexpected scope")
    raw=(folder/'payload.zip').read_bytes()
    if sha256(raw).hexdigest()!=m["payload"]["sha256"]: raise ValueError("unexpected archive")
    expected={"core":("bin/hello","hello",0o755),"help":("doc/help.txt","help.txt",0o644)}
    files=[]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for c in m['components']:
            id=c['id']
            name,source,required_mode=expected[id]
            if mode_by_role.get(id)!=required_mode: raise ValueError("missing/incompatible mode")
            data=z.read(name)
            if (data!=(HERE/'input'/source).read_bytes() or
                c['files']!=[{"path":name,"size_bytes":len(data),"sha256":sha256(data).hexdigest()}]):
                raise ValueError("source or inventory mismatch")
            files.append(File(name,data,mode_by_role[id]))
        if z.namelist()!=sorted(f.name for f in files): raise ValueError("unexpected carrier")
    return Job('usk-ext-example',m["product_version"],tuple(files))

EPOCH=1600000000
def portable(job,where):
    path=where/'sample.tar'
    with tarfile.open(path,'x',format=tarfile.USTAR_FORMAT) as tf:
        for f in job.entries:
            info=tarfile.TarInfo(f.name)
            info.size=len(f.data);info.mode=f.mode;info.mtime=EPOCH
            tf.addfile(info,io.BytesIO(f.data))
    return path

def debian(job,where):
    # Fixed test-project installation map. This adapter imports no USK code.
    dest={"bin/hello":"usr/bin/usk-ext-example",
          "doc/help.txt":"usr/share/doc/usk-ext-example/help.txt"}
    root=where/'stage'
    root.mkdir()
    ctl=root/'DEBIAN/control'
    ctl.parent.mkdir()
    ctl.write_text(f"""Package: {job.name}
Version: {job.version}
Architecture: all
Section: misc
Priority: optional
Maintainer: Example Lab <demo@example.invalid>
Description: Example of a distribution projection for inspection only
 This package is generated as a format test.
""",encoding='ascii')
    for f in job.entries:
        d=root/dest[f.name]
        d.parent.mkdir(parents=True,exist_ok=True)
        d.write_bytes(f.data);d.chmod(f.mode)
    ctl.chmod(0o644)
    for item in [root,*root.rglob('*')]:
        if item.is_dir(): item.chmod(0o755)
        os.utime(item,(EPOCH,EPOCH))
    destfile=where/'sample.deb'
    subprocess.run(['dpkg-deb','--root-owner-group','-Znone','--build',root,destfile],
                   check=True,env={**os.environ,'SOURCE_DATE_EPOCH':str(EPOCH)},
                   stdout=subprocess.PIPE)
    return destfile
