import struct,sys,os,re,subprocess,hashlib,glob
# usage: certs_all.py <fw_diff dir>
base=sys.argv[1]
def tlv(b,o):
  t=b[o];l=b[o+1];h=2
  if l&0x80:
    n=l&0x7f;l=int.from_bytes(b[o+2:o+2+n],'big');h=2+n
  return t,h,l
def keyfps(der):
  r=[]
  for m in re.finditer(re.escape(bytes.fromhex('2a864886f70d010101')),der):
    # find following BIT STRING modulus: search 0x02 0x82 0x01 0x01 0x00
    i=der.find(b'\x02\x82\x01\x01\x00',m.end())
    if i<0 or i-m.end()>40: continue
    n=der[i+5:i+5+256];r.append(hashlib.sha256(n).hexdigest()[:12])
  return r
for v in ['b7D0528','b9D0806','b11D0326','b17D0430']:
  for fn in sorted(glob.glob(f'{base}/{v}/parts/*')):
    d=open(fn,'rb').read()
    for m in re.finditer(b'\x88\x16\x88\x58',d):
      o=m.start()
      if o%16: continue
      sz,=struct.unpack('<I',d[o+4:o+8]);name=d[o+8:o+40].split(b'\0')[0].decode(errors='replace')
      if not name.startswith('cert'): continue
      der=d[o+0x200:o+0x200+sz]
      r=subprocess.run(['openssl','asn1parse','-inform','DER'],input=der,capture_output=True).stdout.decode()
      lines=r.splitlines();vals=[]
      for i,l in enumerate(lines):
        if 'OBJECT' in l and '2.16.886.2454' in l:
          oid=l.split(':')[-1].strip().replace('2.16.886.2454.','')
          nxt=lines[i+1]
          if 'INTEGER' in nxt or 'PRINTABLE' in nxt: val=nxt.split(':')[-1].strip()
          else: val='bits'+nxt.split('l=')[1].split()[0]
          if oid in ('2.1','2.4'): continue
          vals.append(f"{oid}={val}")
      print(v,os.path.basename(fn),hex(o),name,' '.join(vals),'keys='+','.join(keyfps(der)))
