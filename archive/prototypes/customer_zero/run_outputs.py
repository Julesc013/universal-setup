# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""External test consumer: one authored inventory, two format writers, independent readback."""
from pathlib import Path
import io,json,os,hashlib,subprocess,sys,tarfile,tempfile
from author_probe import HERE, make
from outputs import materialize,portable,debian

def check(path,help_requested):
    # Independent expected destinations, contents and permissions.
    if path.suffix=='.deb':
        get=lambda f:subprocess.check_output(['dpkg-deb','--field',path,f],text=True).strip()
        assert [get(k) for k in ['Package','Version','Architecture']]==['usk-ext-example','1.0.0','all']
        data=subprocess.check_output(['dpkg-deb','--fsys-tarfile',path])
        app,doc='usr/bin/usk-ext-example','usr/share/doc/usk-ext-example/help.txt'
    else:
        data=path.read_bytes()
        app,doc='bin/hello','doc/help.txt'
    expected={app:('hello',0o755)}
    if help_requested: expected[doc]=('help.txt',0o644)
    seen={}
    with tarfile.open(fileobj=io.BytesIO(data)) as r:
        for m in r:
            if m.isdir():continue
            name=m.name.removeprefix('./')
            assert m.isfile() and name in expected and name not in seen and m.uid==m.gid==0
            source,mode=expected[name]
            payload=r.extractfile(m).read()
            assert payload==(HERE/'input'/source).read_bytes() and m.mode==mode
            seen[name]={'sha256':hashlib.sha256(payload).hexdigest(),'mode':oct(m.mode)}
    assert set(seen)==set(expected)
    return {'files':seen,'size':path.stat().st_size,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}

def exercise(checkout,storage):
    probes=make(checkout,storage)
    out={}
    final={}
    for choice in probes["debian-trixie"]["components"]:
        location=storage/('selected-'+'-'.join(choice))
        location.mkdir()
        script=checkout/'tools/usk_bundle_selection.py'
        original=storage/'debian-trixie/product.bundle.json'
        cmd=[sys.executable,'-B',str(script)]
        args=['--output-dir',str(location)]
        sel=['--select','help'] if 'help' in choice else []
        receipt=json.loads(subprocess.check_output(cmd+['finalize','--bundle',str(original)]+args+sel))
        checked=json.loads(subprocess.check_output(cmd+['inspect','--source-bundle',str(original)]+args))
        assert receipt==checked and receipt['selected_components']==choice
        final['-'.join(choice)]=checked
        for bad in [{},{'core':0o644}]:
            try: materialize(location,bad)
            except ValueError as err: assert 'mode' in str(err)
            else: raise AssertionError('should require executable semantics')
        job=materialize(location,json.loads((HERE/'input/intent.json').read_bytes()))
        for render in [portable,debian]:
            key=render.__name__+'-'+'-'.join(choice)
            for n in [1,2]:
                dst=storage/(key+str(n))
                dst.mkdir()
                answer=check(render(job,dst),'help' in choice)
                if key in out: assert answer==out[key]
                out[key]=answer
    return dict(author=probes,finalized=final,repeated_builds=2,outputs=out)

if __name__=='__main__':
    if not __debug__: raise RuntimeError("Checks require normal Python, without -O")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(sys.argv[1]).resolve(),Path(tmp)),indent=2))
