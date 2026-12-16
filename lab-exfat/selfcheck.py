#!/usr/bin/env python3
"""Pre-flight self-check. Exit 0 only if every check passes."""
import struct, hashlib, importlib.util, contextlib, io, os, sys
HERE=os.path.dirname(os.path.abspath(__file__))
_A=os.path.join(HERE,'..','backups','artifacts')
KERNEL=next((x for x in ('/tmp/uImage-2743.bin',os.path.join(_A,'uImage-2743.bin')) if os.path.exists(x)),'/tmp/uImage-2743.bin')
MODULE=next((x for x in ('/tmp/exfat_core.ko',os.path.join(_A,'exfat_core.ko')) if os.path.exists(x)),'/tmp/exfat_core.ko')
BASE=0xc0008000
ok=True
def chk(name,cond,msg):
    global ok
    print(('  PASS  ' if cond else '  FAIL  ')+name+': '+msg)
    ok = ok and cond

def load(mod):
    spec=importlib.util.spec_from_file_location(mod, os.path.join(HERE,mod+'.py'))
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

print('=== lab-exfat self-check ===')
for f,exp in ((KERNEL,'72b2673e1e7b200cd3640a929e52609548e6e2e36e6d09923589d9cc6cf56453'),
              (MODULE,'9905f0dd05deac7431b4e004288e9960ad6150a1f0959ea0506cc20ccc763d48')):
    if not os.path.exists(f):
        chk('sha256 '+f, False, 'MISSING'); continue
    h=hashlib.sha256(open(f,'rb').read()).hexdigest()
    chk('sha256 %s'%os.path.basename(f), h==exp, h[:16]+'...')

sim=load('simloop')
chk('simloop span(67)', sim.span(67)==1980, 'span=%d, iterations=%d'%(sim.span(67),67-1))

gen=load('exfatgen')
buf=io.StringIO()
with contextlib.redirect_stdout(buf):
    img=gen.build_image()
chk('exfatgen builds', len(img)==8388608, '%d bytes'%len(img))
es=gen.entry_set('X',67,2,4096)
chk('entry set n=67', es[0][1]==67 and len(es)==68, 'primary byte[1]=%d, %d entries'%(es[0][1],len(es)))

d=open(KERNEL,'rb').read()
w=lambda va: struct.unpack_from('<I',d,va-BASE)[0]
runs=[];start=None
for va in range(BASE,BASE+0x8000,4):
    if w(va)==0:
        if start is None: start=va
    else:
        if start is not None: runs.append((start,va)); start=None
if start: runs.append((start,BASE+0x8000))
big=max(runs,key=lambda r:r[1]-r[0])
chk('cave census', big==(0xc0008398,0xc0009040), '%d B at 0x%08x'%(big[1]-big[0],big[0]))

def infunc(va):
    for a in range(va,max(BASE,va-0x2000),-4):
        if w(a)==0xe1a0c00d and (w(a+4)&0xffff0000)==0xe92d0000: return a
    return None
addrs={'copy window':0xc010f464,'memcpy':0xc020b160,'v7_coherent_kern_range':0xc001d848,
       'call_usermodehelper':0xc003b8bc,'post-copy saver':0xc04b3610,'flush wrapper':0xc001292c}
n=sum(1 for v in addrs.values() if infunc(v))
chk('corrected addrs in-function', n==6, '%d/6'%n)

# the retraction check: no in-code ldm-from-ip pivot loading r2,r3,pc may exist
found=[]
for va in range(BASE,BASE+len(d)-4,4):
    v=w(va)
    if (v&0x0e000000)==0x08000000 and (v&0x00100000):
        rl=v&0xffff
        if (rl>>2)&1 and (rl>>3)&1 and (rl>>15)&1 and ((v>>16)&0xf)==0xc and infunc(va):
            found.append(va)
chk('no in-code ldm-ip pivot (§4 retraction stands)', not found, '%d hits'%len(found))

p1=os.path.join(HERE,'p1-test.img')
if os.path.exists(p1): os.remove(p1)
print('\n=== %s ==='%('ALL CHECKS PASS' if ok else 'FAILURES ABOVE'))
sys.exit(0 if ok else 1)
