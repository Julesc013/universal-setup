# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Run only the pinned USK author CLI against the two local example files."""
import hashlib, json, os, pathlib, subprocess, sys, zipfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
REV='1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d'
def invoke(checkout,*argv,ok=True):
    cmd=[sys.executable,'-B',str(checkout/'tools/usk_bundle_author.py'),*map(str,argv)]
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if (p.returncode==0)!=ok: raise RuntimeError((p.returncode,p.stdout,p.stderr))
    return (p.stdout if ok else p.stderr).strip()
def make(checkout,out):
    rev=subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()
    if rev!=REV: raise RuntimeError("Use the indicated USK commit")
    for f in ('tools/usk_bundle_author.py','tools/usk_component_resolver.py','tools/usk_bundle_selection.py'):
        if (checkout/f).read_bytes()!=subprocess.check_output(['git','-C',str(checkout),'show',REV+':'+f]):
            raise ValueError('Modified USK input '+f)
    (out/'product').mkdir(parents=True)
    source=out/'product/project.json'
    for f in ('project.json','hello','help.txt'):
        (out/'product'/f).write_bytes((HERE/'input'/f).read_bytes())
    (out/'product/hello').chmod(0o755)
    results={}
    for t in ['debian-trixie','example-private-os']:
        target=out/t
        target.mkdir()
        bundle=target/'product.bundle.json'
        built=invoke(checkout,'build','--source',source,'--target',t,'--output-dir',target)
        reopened=invoke(checkout,'inspect','--bundle',bundle)
        assert built==reopened
        selection=[]
        for args in [[],['--select','help']]:
            selection.append(json.loads(invoke(checkout,'resolve','--bundle',bundle,*args)))
        assert selection==[['core'],['core','help']]
        meta=json.loads(bundle.read_text())
        with zipfile.ZipFile(target/'payload.zip') as z:
            assert z.read('bin/hello')==(HERE/'input/hello').read_bytes()
            info={i.filename:oct((i.external_attr>>16)&0o777) for i in z.infolist()}
        results[t]=dict(payload=built,components=selection,modes=info,
                        target=meta['target'],source_mode=oct((out/'product/hello').stat().st_mode & 0o777))
    assert len({v['payload'] for v in results.values()})==1
    # Alter only an unrequested target. Preserve the source, change a destination.
    obj=json.loads(source.read_text())
    obj['components'][0]['variants'][1]['files'][0]['path']='bin/café'
    alt=out/'product/alternative.json'
    alt.write_text(json.dumps(obj))
    bad=out/'bad'
    bad.mkdir()
    error=invoke(checkout,'build','--source',alt,'--target','debian-trixie','--output-dir',bad,ok=False)
    assert 'invalid bundle path' in error and not list(bad.iterdir())
    results['unrequested_destination_rejection']=error
    return results
if __name__=='__main__':
    print(json.dumps(make(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve()),indent=2))
