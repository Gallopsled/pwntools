.. testsetup:: *

   from pwn import *

   # Echo server for messages shorter than 126 bytes
   def echo(client):
       def send(opcode, data):
           size = bytes([len(data)]) if len(data) < 126 else b'\x7e' + p16(len(data), endian='big')
           client.send(bytes([0x80 | opcode]) + size + data)

       request = client.recvuntil(b'\r\n\r\n')
       if b'/forbidden' in request:
           client.send(b'HTTP/1.1 403 Forbidden\r\n\r\n')
           return client.close()
       key = re.search(rb'Sec-WebSocket-Key: (\S+)', request)[1]
       accept = b64e(sha1sum(key + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11')).encode()
       protocol = b'Sec-WebSocket-Protocol: chat\r\n' if b'Protocol: chat' in request else b''
       client.send(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                   + protocol + b'Sec-WebSocket-Accept: ' + accept + b'\r\n\r\n')
       if b'/request' in request:
           send(1, request)

       while True:
           try:
               opcode, size = client.recvn(2)
               mask = client.recvn(4)
               data = bytes(a ^ b for a, b in zip(client.recvn(size & 0x7f), mask * 32))
           except EOFError:
               break
           if data == b'exit':
               send(8, p16(4000, endian='big') + b'bye')
           elif opcode & 0xf == 9:
               send(10, data)
           else:
               send(opcode & 0xf, data)

   echo_server = server(bindaddr='127.0.0.1', fam='ipv4', callback=echo)
   url = 'ws://127.0.0.1:%d' % echo_server.lport

.. testcleanup:: *

   echo_server.close()

:mod:`pwnlib.tubes.websockettube` --- WebSockets
===========================================================

.. automodule:: pwnlib.tubes.websockettube

   .. autoclass:: pwnlib.tubes.websockettube.websockettube
      :members:
      :show-inheritance:
