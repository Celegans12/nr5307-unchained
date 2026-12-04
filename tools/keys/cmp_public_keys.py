# Compare our RSA moduli (key_*.n.hex in argv[1]) against every RSA-modulus-shaped value
# found in public reference files (argv[2:] = files/dirs). Exact equality only.
import re,sys,glob,os
ours={os.path.basename(f):bytes.fromhex(open(f).read().strip()) for f in glob.glob(os.path.join(sys.argv[1],'key_*.n.hex'))}
BS=chr(92)
def norm(t): return t.replace(BS+'\r\n','\n').replace(BS+'\n','\n')
def cands(t):
    out=set()
    for s in (t,re.sub(r'"\s*\n\s*"','',t)):
        for m in re.finditer(r'[0-9A-Fa-f]{128,}',s):
            h=m.group(); out.add(bytes.fromhex(h[:len(h)//2*2]))
    for m in re.finditer(r'(?:0x[0-9A-Fa-f]{2}\s*,\s*){63,}0x[0-9A-Fa-f]{2}',t):
        out.add(bytes(int(x,16) for x in re.findall(r'0x([0-9A-Fa-f]{2})',m.group())))
    for m in re.finditer(r'(?:0x[0-9A-Fa-f]{8}\s*,\s*){15,}0x[0-9A-Fa-f]{8}',t):
        ws=re.findall(r'0x([0-9A-Fa-f]{8})',m.group())
        out.add(bytes.fromhex(''.join(ws))); out.add(b''.join(bytes.fromhex(w)[::-1] for w in ws))
    for m in re.finditer(r'\d{300,}',t):
        n=int(m.group()); out.add(n.to_bytes((n.bit_length()+7)//8,'big'))
    return out
files=[]
for a in sys.argv[2:]:
    files+= [p for p in glob.glob(os.path.join(a,'**','*'),recursive=True) if os.path.isfile(p)] if os.path.isdir(a) else [a]
tot=0; mods=set()
for f in sorted(files):
    t=norm(open(f,errors='replace').read())
    for c in cands(t):
        tot+=1
        for v in (c,c[::-1]):
            if len(v) in (128,256,384,512): mods.add((len(v)*8,v[:8].hex(),os.path.basename(f)))
            for k,n in ours.items():
                if n in v or (len(v)>=64 and v[:64] in n): print('MATCH',k,f)
print('files',len(files),'candidates',tot)
seen=set()
for bits,p,f in sorted(mods):
    if (bits,p) in seen: continue
    seen.add((bits,p)); print(bits,p,f)
