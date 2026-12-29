"""Cross-platform smoke of the exact native RELEASE binary; temporary fixtures only."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

exe = pathlib.Path(sys.argv[1]).resolve()
checks=[]
def verify(label, cond):
    if not cond:
        raise AssertionError(label)
    checks.append(label)
def run(*args, expected=0):
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=60)
    if expected==0:
        assert p.returncode==0,(args,p.returncode,p.stdout,p.stderr)
    else:
        assert p.returncode!=0,(args,p.stdout,p.stderr)
    return p
def snap(root):
    return {f.name:(hashlib.sha256(f.read_bytes()).hexdigest(),f.stat().st_ino)
            for f in root.iterdir() if f.is_file() and not f.name.startswith('.')}
with tempfile.TemporaryDirectory(prefix="metka-native-release-") as directory:
    base=pathlib.Path(directory); root=base/"cycle"; root.mkdir()
    for name,value in [('a.txt',b'apple'),('b.txt',b'banana'),('c.txt',b'cherry')]:
        (root/name).write_bytes(value)
    before=snap(root); mapping=base/"map.tsv"; mapping.write_text("a.txt\tb.txt\nb.txt\tc.txt\nc.txt\ta.txt\n",encoding="utf-8")
    plan=base/"plan.json"
    run("plan",root,"--out",plan,"--map",mapping)
    verify("plan read-only",snap(root)==before)
    run("check",plan)
    run("apply",plan,"--yes")
    tx=next(root.glob(".metka-tx-*"))
    verify("cycle bytes+identity",snap(root)=={"b.txt":before["a.txt"],"c.txt":before["b.txt"],"a.txt":before["c.txt"]})
    log=tx/"phase.log"
    with log.open("ab") as f:
        f.write(b"ROLLB");f.flush()
    run("recover",tx,"--yes")
    verify("recover partial-tail bytes+identity",snap(root)==before)
    verify("preserve every complete journal record",log.read_bytes()==b"STAGING\nPUBLISHING\nCOMMITTED\nROLLBACK_STAGE\nRESTORING\nROLLED_BACK\n")
    run("recover",tx,"--yes")
    verify("idempotent recovery",snap(root)==before)
    root2=base/"conflict";root2.mkdir();(root2/"source.txt").write_bytes(b"source")
    p2=base/"conflict.json"
    run("plan",root2,"--out",p2,"--prefix","new_")
    (root2/"new_source.txt").write_bytes(b"unrelated")
    before2=snap(root2)
    run("apply",p2,"--yes",expected=1)
    verify("new destination conflict remains intact",snap(root2)==before2)
print(f"{len(checks)}/{len(checks)} native release checks passed; exact SHA256 {hashlib.sha256(exe.read_bytes()).hexdigest()}")
