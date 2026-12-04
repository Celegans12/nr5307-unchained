# Extract RSA public keys (root key, image key) from MTK cert1 of an image and
# locate them in the preloader (BE/LE byte order, binary and ASCII-hex).
import sys,re,struct,hashlib
sys.path.insert(0,'.')
def tlv(b,o):
  t=b[o];l=b[o+1];h=2
  if l&0x80:
    n=l&0x7f;l=int.from_bytes(b[o+2:o+2+n],'big');h=2+n
  return t,h,l
def children(b,o):
  t,h,l=tlv(b,o);p=o+h;end=o+h+l;r=[]
  while p<end:
    r.append(p);t2,h2,l2=tlv(b,p);p+=h2+l2
  return r
def spki_keys(b):
  out=[]
  for m in re.finditer(rb'\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01',b):
    p=m.end()
    while b[p]!=0x03: p+=1
    t,h,l=tlv(b,p);inner=p+h+1
    n_o,e_o=children(b,inner)[:2]
    t,h,l=tlv(b,n_o);n=b[n_o+h:n_o+h+l].lstrip(b'\0')
    t,h2,l2=tlv(b,e_o);e=int.from_bytes(b[e_o+h2:e_o+h2+l2],'big')
    out.append((n,e))
  return out
img=open(sys.argv[1],'rb').read()
pl=open(sys.argv[2],'rb').read()
seen={}
for m in re.finditer(b'\x88\x16\x88\x58',img):
  o=m.start()
  if o%16: continue
  sz,=struct.unpack('<I',img[o+4:o+8]);name=img[o+8:o+40].split(b'\0')[0]
  if name!=b'cert1': continue
  for n,e in spki_keys(img[o+0x200:o+0x200+sz]): seen[n]=e
for n,e in seen.items():
  print('RSA-%d e=%d sha256(n)=%s'%(len(n)*8,e,hashlib.sha256(n).hexdigest()))
  print('  n[0:16]=%s ... n[-8:]=%s'%(n[:16].hex(),n[-8:].hex()))
  for lab,pat in [('BE',n),('LE',n[::-1]),('hexU',n.hex().upper().encode()),('hexl',n.hex().encode())]:
    print('  in preloader as %s at'%lab,[hex(x.start()) for x in re.finditer(re.escape(pat),pl)])
  open(sys.argv[3]+'_%s.n.hex'%hashlib.sha256(n).hexdigest()[:12],'w').write(n.hex()+'\n')
