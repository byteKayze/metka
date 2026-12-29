"""Independent, destructive operations are confined to TemporaryDirectory fixtures."""
from pathlib import Path
import tempfile, subprocess, hashlib, random, json, os, time, pty, select
root=Path(__file__).parent.resolve()
exe=root/'target/release/metka'
checks=[]
def ck(name,val):
 assert val,name
 checks.append(name)
def command(*args,ok=True):
 r=subprocess.run([str(exe),*map(str,args)],capture_output=True,text=True,timeout=60)
 if ok: assert r.returncode==0,(args,r.stderr)
 return r
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snapshot(p):return {f.name:(sha(f),f.stat().st_ino) for f in p.iterdir() if f.is_file() and not f.name.startswith('.')}
rng=random.Random(741)
with tempfile.TemporaryDirectory(prefix='metka-qa-') as td:
 base=Path(td); folder=base/'assets';folder.mkdir()
 for i in range(128):
  (folder/f'asset_{i:03}.png').write_bytes(rng.randbytes(4096+i))
 original=snapshot(folder)
 entries=list(original); perm=entries[1:]+entries[:1]
 mapping=base/'map.tsv';mapping.write_text(''.join(f'{a}\t{b}\n' for a,b in zip(entries,perm)))
 plan=base/'plan.json'
 start=time.monotonic(); command('plan',folder,'--out',plan,'--map',mapping)
 ck('128 source files untouched during plan',snapshot(folder)==original)
 j=json.loads(plan.read_text());ck('128 fingerprint records',len(j['body']['entries'])==128)
 ck('independent source hash and identity',all(e['fingerprint']['sha256']==original[e['from']][0] and int(e['fingerprint']['identity'].split(':')[-1])==original[e['from']][1] for e in j['body']['entries']))
 command('check',plan)
 command('apply',plan,'--yes')
 tx=next(folder.glob('.metka-tx-*'))
 changed=snapshot(folder)
 ck('128-cycle content and identity',changed=={b:original[a] for a,b in zip(entries,perm)})
 j=json.loads(command('audit',tx,'--json').stdout)
 ck('audit all 128 target identities',j['verified'] and len(j['rows'])==128 and all(x['actual']=='target' for x in j['rows']))
 command('recover',tx,'--yes')
 ck('128-cycle exact original bytes+inode',snapshot(folder)==original)
 j=json.loads(command('audit',tx,'--json').stdout);ck('audit all 128 originals',j['verified'] and all(x['actual']=='original' for x in j['rows']))
 print('128 item transaction elapsed seconds',round(time.monotonic()-start,3))
 # Simulate externally inserted destination after planning.
 (folder/'foreign.txt').write_bytes(b'owner data')
 mp=base/'mp.tsv';mp.write_text('asset_000.png\tnew.txt\n')
 p2=base/'p2.json';command('plan',folder,'--out',p2,'--map',mp)
 (folder/'new.txt').write_bytes(b'do not overwrite')
 before=snapshot(folder);r=command('apply',p2,'--yes',ok=False)
 ck('release refuses changed target',r.returncode!=0 and snapshot(folder)==before)
 # Actual TTY wizard from the built release, captures native interaction.
 wizard_path=base/'wizard.json';fd,slave=pty.openpty()
 proc=subprocess.Popen([str(exe),'ui'],stdin=slave,stdout=slave,stderr=slave,close_fds=True)
 os.close(slave)
 data=b'';answers=iter([str(folder),'test_','','png','n','',''])
 # read prompt by prompt; cancel at save prompt, never mutate files
 for answer in answers:
  end=time.monotonic()+10
  while not data.endswith(b': '):
   if time.monotonic()>end:raise AssertionError('PTY prompt timeout')
   if select.select([fd],[],[],.2)[0]:data+=os.read(fd,65536)
  os.write(fd,(answer+'\n').encode()); data+=b'\n'
 while proc.poll() is None:
  if select.select([fd],[],[],.2)[0]:
   try:data+=os.read(fd,65536)
   except OSError:break
 try:
  while True:data+=os.read(fd,65536)
 except OSError:pass
 os.close(fd);proc.wait(timeout=10)
 text=data.decode('utf-8','replace')
 ck('native PTY wizard cancels without write',proc.returncode==0 and 'Files untouched' in text and 'Cancelled' in text and snapshot(folder)==before)
 (root/'PTY-transcript.txt').write_text(text.replace(str(base),'/tmp/metka-demo'))
 # Real SIGKILL of production release while transaction staging/publishing.
 for phase in ('STAGING','PUBLISHING'):
  folder=base/phase;folder.mkdir()
  for i in range(160):(folder/f'f{i:03}.dat').write_bytes(rng.randbytes(32768))
  before=snapshot(folder);p=base/(phase+'.json');command('plan',folder,'--out',p,'--prefix','renamed_')
  proc=subprocess.Popen([str(exe),'apply',str(p),'--yes'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  end=time.monotonic()+20;tx=None;killed=False
  while proc.poll() is None and time.monotonic()<end:
   matches=list(folder.glob('.metka-tx-*'))
   if matches:
    tx=matches[0]
    try:
     state=(tx/'phase.log').read_text()
     staged=len(list(tx.glob('stage-*')))
     if state.strip().endswith(phase) and ((phase=='STAGING' and 0<staged<160) or (phase=='PUBLISHING' and 0<staged<160)):
      proc.kill();killed=True;break
    except FileNotFoundError:pass
   time.sleep(.001)
  proc.communicate(timeout=30)
  ck('actual SIGKILL '+phase,killed and proc.returncode<0 and tx is not None)
  command('recover',tx,'--yes')
  ck('actual SIGKILL restored '+phase,snapshot(folder)==before)
print(f'{len(checks)}/{len(checks)} PASS')
for c in checks:print('PASS',c)
