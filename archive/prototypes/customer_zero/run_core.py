# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Proof of boundary only. Requires GCC/G++ and dpkg-query, no checkout."""
import hashlib, json, os, pathlib, shutil, subprocess, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE=['-Wall','-Wextra','-Werror','-pedantic-errors','-Os','-Ipublic']
def execute(*args):
    return subprocess.check_output(args,text=True,env={**os.environ,"LC_ALL":"C"})
def emit(main):
    pub=main/'public';pub.mkdir()
    shutil.copyfile(HERE/'sdk/review.h',pub/'review.h')
    # Stage just the implementation under test, not the repo.
    shutil.copyfile(HERE/'core/review.c',main/'code.c')
    c=['gcc','-std=c90',*BASE]
    objects={}
    for bits in ['32','64']:
        obj='rule'+bits+'.o'
        execute(*c,'-m'+bits,'-ffreestanding','-fno-pie','-fno-stack-protector',
                '-nostdinc','-isystem',execute('gcc','-print-file-name=include').strip(),
                '-c','code.c','-o',obj)
        undef=execute('nm','-u',obj).strip()
        assert not undef,undef
        objects[bits]={'undefined':undef,'size_table':execute('size',obj).strip().splitlines()[-1].split()[:3]}
    # Normal host object compiled only once. Remove source before adapters.
    execute(*c,'-c','code.c','-o','rule.o')
    (main/'code.c').unlink()
    checksum=lambda: hashlib.sha256((main/'rule.o').read_bytes()).hexdigest()
    digest=checksum()
    for code,src,cmd in [('stock','stock/dpkg.c',c),
                         ('external','third-party/record.cpp',['g++','-std=c++17','-fno-rtti','-fno-exceptions',*BASE]),
                         ('consumer','test/consumer.c',c)]:
        name=Path(src).name
        shutil.copyfile(HERE/src,main/name)
        execute(*cmd,'-c',name,'-o',code+'.o')
        (main/name).unlink()
    execute('gcc','rule.o','stock.o','external.o','consumer.o','-o','study')
    assert digest==checksum()
    return objects,digest
def run(tmp):
    os.chdir(tmp)
    objects,digest=emit(tmp)
    db=tmp/'db';db.mkdir()
    status=(HERE/'db/status').read_text()
    lines={}
    for k,name in [('P','install ok installed'),('I','install ok unpacked'),
                   ('N','deinstall ok not-installed'),('X','hold ok installed')]:
        (db/'status').write_text(status.replace('install ok installed',name))
        line=execute('dpkg-query','--admindir='+str(db),'-W',
            r'-f=${Package}\t${Architecture}\t${Version}\t${Status}\n','usk-ext-example')
        if k=='N': assert line=='usk-ext-example\tall\t\tunknown ok not-installed\n',repr(line)
        else: assert line.endswith(name+'\n'),repr(line)
        lines[k]=line
        Path(k+'.line').write_text(line)
    for k,s in dict(N='0',P='1',I='2',X='9').items():
        Path(k+'.record').write_bytes(('TRIP0007/M/'+s).ljust(80).encode('cp037'))
    Path('short.record').write_bytes(Path('P.record').read_bytes()[:79])
    Path('long.record').write_bytes(Path('P.record').read_bytes()+b' ')
    Path('wrong-key.record').write_bytes('TRIP1007/M/1'.ljust(80).encode('cp037'))
    # Ordered expectations come from a decision table, independently of C code.
    results=[]
    def check(mode,dpkg,rec,expected):
        actual=execute('./study',dpkg+'.line',rec+'.record',mode).strip()
        assert actual==expected,(mode,dpkg,rec,actual,expected)
        results.append([mode,dpkg,rec,actual])
    no,stock,ext,unknown,amb,partial='0 0','1 10','1 20','2 0','3 0','4 0'
    for a,row in zip('NPIX',[[no,ext,partial,unknown],[stock,amb,partial,unknown],
                             [partial,partial,partial,partial],[unknown,unknown,partial,unknown]]):
        for b,want in zip('NPIX',row): check('both',a,b,want)
    for m in ['size','version','wrong','missing','duplicate','empty']:
        check(m,'P','N','5 0')
    for k in ['short','long','wrong-key']:
        check('both','P',k,unknown)
    check('over','P','N','6 0')
    check('switched','N','P','7 0')
    check('switched','P','N',stock)
    check('switched','N','N','7 0')
    check('other-scope','P','N',unknown)
    check('stock','P','N',stock)
    check('extra','N','P',ext)
    return dict(host=execute('gcc','-dumpmachine').strip(),gcc=execute('gcc','-dumpfullversion').strip(),
                dpkg_query=execute('dpkg-query','--version').splitlines()[0],
                objects=objects,host_core_sha256=digest,lines=lines,passed=len(results),cases=results)
if __name__=='__main__':
    if not __debug__: raise RuntimeError("Checks require normal Python, without -O")
    with tempfile.TemporaryDirectory() as tmp:
        prev=Path.cwd()
        try: output=run(Path(tmp))
        finally: os.chdir(prev)
    print(json.dumps(output,indent=2))
