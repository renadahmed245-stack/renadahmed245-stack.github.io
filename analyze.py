from pathlib import Path
import hashlib, struct, socket, sys, platform
b=Path(__file__).with_name('synthetic.pcap').read_bytes()
print('Python',sys.version.split()[0],platform.platform())
print('SHA-256',hashlib.sha256(b).hexdigest())
assert b[:4]==bytes.fromhex('d4c3b2a1')
t,us,n,original=struct.unpack_from('<IIII',b,24)
f=b[40:40+n]; assert len(f)==n==original
assert f[12:14]==bytes.fromhex('0800') and f[23]==17
print('IPv4',socket.inet_ntoa(f[26:30]),'->',socket.inet_ntoa(f[30:34]))
print('UDP ports',struct.unpack_from('!HH',f,34))
i=54; labels=[]
while f[i]:
 n=f[i]; i+=1; labels.append(f[i:i+n].decode()); i+=n
print('DNS query','.'.join(labels))
print('Capture epoch',t)
