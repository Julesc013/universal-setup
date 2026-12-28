# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Customer-zero trial. Python tools only. Does not install on the real host."""
from pathlib import Path
import hashlib, json, os, shutil, subprocess, sys, tempfile, zipfile
from author_probe import HERE, REV
MODS=['usk_bundle_author.py','usk_component_resolver.py','usk_bundle_selection.py']
MEMBERS=['setup-tools.pyz','LICENSE','customer.json']
NAME='usk-author-fixture'
PYTHON=str(Path(sys.executable).absolute())
def require(v,reason):
    if not v:raise ValueError(reason)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def digest(d):
    return {p.relative_to(d).as_posix():sha(p) for p in sorted(d.rglob('*')) if p.is_file()}
def cli(file,*args,cwd,python=PYTHON,script=False,ok=True):
    # No site packages, inherited Python paths, network or checkout in the child.
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}
    flags=['-E','-s','-S','-B'] if script else ['-I','-S','-B']
    res=subprocess.run([python,*flags,str(file),*map(str,args)],
                 cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    require((res.returncode==0)==ok,res.stderr[:400])
    return (res.stdout if ok else res.stderr).strip()
def make_seed(checkout,dest,build=1):
    def get(key):
        content=subprocess.check_output(['git','-C',checkout,'show',REV+':'+key])
        require((checkout/key).read_bytes()==content,'modified '+key)
        return content
    require(subprocess.check_output(['git','-C',checkout,'rev-parse','HEAD'],text=True).strip()==REV,'unverified source')
    dest.mkdir()
    license_bytes=get('LICENSE')
    (dest/'LICENSE').write_bytes(license_bytes)
    cfg=json.loads((HERE/'customer/customer.json').read_bytes())
    cfg['product_version']='0.0.'+str(build)
    (dest/'customer.json').write_text(json.dumps(cfg,indent=2)+'\n')
    entry=(HERE/'customer/entry.py.in').read_text().replace('BUILDNUM',str(build)).encode()
    items={'__main__.py':entry,'LICENSE':license_bytes}
    items.update({n:get('tools/'+n) for n in MODS})
    with zipfile.ZipFile(dest/'setup-tools.pyz','x') as w:
        for name,data in sorted(items.items()):
            z=zipfile.ZipInfo(name,(2000,1,1,0,0,0))
            z.create_system=3;z.external_attr=0o100644<<16
            w.writestr(z,data)
    return digest(dest)

def build(tool,source,dst,cwd,script=False,python=PYTHON):
    dst.mkdir()
    bundle=dst/'product.bundle.json'
    key=cli(tool,'build','--source',source/'customer.json','--target','python3-host','--output-dir',dst,
            cwd=cwd,script=script,python=python)
    require(key==sha(dst/'payload.zip'),'payload identity')
    require(cli(tool,'inspect','--bundle',bundle,cwd=cwd,script=script,python=python)==key,'inspect')
    return digest(dst)

def unpack_owned(payload,dst,want):
    dst.mkdir()
    with zipfile.ZipFile(payload) as z:
        require(sorted(z.namelist())==sorted(MEMBERS),'unexpected contents')
        for name in MEMBERS:
            raw=z.read(name)
            require(hashlib.sha256(raw).hexdigest()==want[name],'unexpected bytes')
            (dst/name).write_bytes(raw)
    require(digest(dst)==want,'unpack')

def run_study(checkout,out,dopkg=False):
    cwd=out/'other location'
    cwd.mkdir()
    seed=out/'seed'
    want=make_seed(checkout,seed)
    reloc=out/'Portable tools – 旅'
    start=build(checkout/'tools/usk_bundle_author.py',seed,out/'initial',cwd,script=True)
    unpack_owned(out/'initial/payload.zip',reloc,want)
    shutil.rmtree(seed)
    tool=reloc/'setup-tools.pyz'
    require(REV in cli(tool,'--study-info',cwd=cwd),'identity')
    first=build(tool,reloc,out/'first',cwd)
    require(first==start,'mismatch after relocation')
    # Select and independently re-open the author's own package.
    orig=out/'first/product.bundle.json'
    finalized=out/'final'
    finalized.mkdir()
    rec=json.loads(cli(tool,'selection','finalize','--bundle',orig,'--output-dir',finalized,cwd=cwd))
    reread=json.loads(cli(tool,'selection','inspect','--source-bundle',orig,'--output-dir',finalized,cwd=cwd))
    require(rec==reread and rec['selected_components']==['tools'],'selection')
    copy=out/'second destination'
    unpack_owned(finalized/'payload.zip',copy,want)
    second=build(copy/'setup-tools.pyz',copy,out/'second',cwd)
    require(second==first,'second generation')
    results=dict(revision=REV,tool_size=tool.stat().st_size,tool_sha256=sha(tool),identity=want,
                 script_seed=start,relocated=first,second=second,selection=rec,python=sys.version.split()[0])
    alt='/usr/bin/python3'
    if Path(alt).exists() and not Path(alt).samefile(PYTHON):
        rep=build(tool,reloc,out/'alt',cwd,python=alt)
        require(rep==start,'two interpreters')
        results['second_interpreter']=[subprocess.check_output([alt,'-V'],text=True).strip(),rep]
    # Independent downstream usage after relocation, without another USK component.
    target=out/'other product'
    target.mkdir()
    result=cli(tool,'build','--source',HERE/'input/project.json','--target','debian-trixie','--output-dir',target,cwd=cwd)
    require(result==sha(target/'payload.zip'),'third party payload')
    expected=json.loads((HERE/'results/outputs.json').read_bytes())['author']['debian-trixie']['payload']
    require(result==expected,'third party output changed')
    results['unrelated_payload']=result
    require(want==digest(reloc)==digest(copy) and not list(cwd.iterdir()),'source/working directory drift')
    if dopkg: results['delegated']=delegate(checkout,out,cwd,copy,want,start)
    return results

def delegate(checkout,out,cwd,src,want,first):
    # Debian lab only. Private synthetic root. No maintainer scripts,
    # system package database, privilege elevation or host environment hooks.
    require(hasattr(os,'geteuid') and os.geteuid()!=0,'requires nonroot disposable Debian lab')
    dp=Path('/usr/bin/dpkg')
    require(dp.exists() and Path('/usr/bin/dpkg-deb').exists(),'requires dpkg')
    conf=[Path('/etc/dpkg/dpkg.cfg'),*Path('/etc/dpkg/dpkg.cfg.d').glob('*')]
    for f in conf:
        if f.is_file():
            for row in f.read_text().splitlines():
                row=row.strip()
                if row and not row.startswith('#'):
                    require(row.startswith(('path-exclude /usr/share/','path-include /usr/share/')) or row in ('force-unsafe-io','no-debsig','log /var/log/dpkg.log'),
                            'only known lab defaults; use a clean disposable environment')
    private=out/'test-root'
    private.mkdir()
    db=private/'var/lib/dpkg'
    db.mkdir(parents=True)
    (db/'status').touch()
    home=out/'home'
    home.mkdir()
    env=dict(LC_ALL='C.UTF-8',PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME=str(home),
             TMPDIR=str(cwd),SOURCE_DATE_EPOCH='1600000000')
    log=out/'dpkg.log'
    notes=[]
    def run(*cmd):
        r=subprocess.run(cmd,env=env,cwd=cwd,capture_output=True,text=True)
        require(r.returncode==0,r.stderr[:460])
        return r.stdout
    def manage(action,operand):
        require(private.parent==out and not private.is_symlink() and private!=Path('/'),'unowned root')
        require(action in ('--install','--remove'),'unknown action')
        run(str(dp),'--root='+str(private),'--log='+str(log),
            '--force-not-root','--no-force-unsafe-io',action,operand)
    def attested(ver):
        state=run('/usr/bin/dpkg-query','--admindir='+str(db),'-W',
                  r'-f=${Version}|${Status}',NAME)
        require(state==ver+'|install ok installed','owner status')
        return state
    def package(folder,version):
        root=out/('native-'+version)
        data=root/'usr/share'/NAME
        data.mkdir(parents=True)
        for fn in MEMBERS: shutil.copyfile(folder/fn,data/fn)
        ctl=root/'DEBIAN/control'
        ctl.parent.mkdir()
        ctl.write_text(f"""Package: {NAME}
Version: {version}
Architecture: all
Section: devel
Priority: optional
Maintainer: Lab <fixture@example.invalid>
Description: Non-distributed test data for an external Python interpreter
 Format and owner roundtrip only. No self-contained runtime or scripts.
""")
        for p in [root,*root.rglob('*')]:
            p.chmod(0o755 if p.is_dir() else 0o644)
            os.utime(p,(1600000000,1600000000))
        path=out/(version+'.deb')
        run('/usr/bin/dpkg-deb','-Znone','--build',root,path)
        return path
    def prove(path,version,wanted,expected,stage):
        st=attested(version)
        require(digest(path)==wanted,'installed bytes')
        require(build(path/'setup-tools.pyz',path,out/('again-'+stage),cwd)==expected,
                'rebuild after '+stage)
        notes.append([stage,st,'exact self-package'])
    install=private/'usr/share'/NAME
    package1=package(src,'0.0.1')
    manage('--install',package1)
    prove(install,'0.0.1',want,first,'install')
    other=install/'foreign.txt'
    other.write_bytes(b'unrelated')
    # Change only fixture/release identity and wrapper; actual USK revision stays fixed.
    newer=out/'author-2'
    want2=make_seed(checkout,newer,2)
    second=build(install/'setup-tools.pyz',newer,out/'newbundle',cwd)
    check=out/'version2'
    unpack_owned(out/'newbundle/payload.zip',check,want2)
    package2=package(check,'0.0.2')
    wanted={**want2,'foreign.txt':sha(other)}
    manage('--install',package2)
    prove(install,'0.0.2',wanted,second,'upgrade')
    (install/'setup-tools.pyz').unlink()
    require(not (install/'setup-tools.pyz').exists(),'fault injection')
    # Prior .deb is outside the target. No reliance on broken installed copy.
    manage('--install',package2)
    prove(install,'0.0.2',wanted,second,'reinstall-after-loss')
    manage('--remove',NAME)
    require(digest(install)=={'foreign.txt':wanted['foreign.txt']},'removal drift')
    require(other.read_bytes()==b'unrelated' and digest(src)==want,'user and portable isolation')
    remaining=run('/usr/bin/dpkg-query','--admindir='+str(db),'-W',r'-f=${Package}|${Status}\n')
    require('install ok installed' not in remaining,'still installed')
    notes.append(['remove','no installed record','foreign file and portable copy preserved'])
    return dict(owner=run(str(dp),'--version').splitlines()[0],root='private, disposable',observations=notes)

if __name__=='__main__':
    if len(sys.argv) not in [2,3] or len(sys.argv)==3 and sys.argv[2]!='--disposable-debian':
        raise SystemExit('usage: customer_zero.py CHECKOUT [--disposable-debian]')
    with tempfile.TemporaryDirectory(prefix='usk-customer-') as root:
        print(json.dumps(run_study(Path(sys.argv[1]).resolve(),Path(root),len(sys.argv)==3),indent=2))
