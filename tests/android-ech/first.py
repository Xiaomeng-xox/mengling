import socket,select,threading
def pump(c,mode):
 with c,socket.create_connection(('127.0.0.1',29443)) as d:
  h=c.recv(5,socket.MSG_WAITALL)
  hello=c.recv(int.from_bytes(h[3:5],'big'),socket.MSG_WAITALL)
  print(mode,'outer',b'public.example' in hello,'inner',b'inner.example' in hello,flush=True)
  assert (b'public.example' in hello)==(mode!='default')
  assert (b'inner.example' in hello)==(mode=='default')
  d.sendall(h+hello)
  while True:
   a=select.select([c,d],[],[],5)[0]
   if not a:return
   for src in a:
    try: data=src.recv(65536)
    except ConnectionResetError: return
    if not data:return
    (d if src==c else c).sendall(data)
with socket.create_server(('127.0.0.1',28443)) as s:
 for mode in ['valid','wrong','default','hybrid']:
  s.settimeout(8)
  c,_=s.accept()
  threading.Thread(target=pump,args=(c,mode)).start()
