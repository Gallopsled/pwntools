from __future__ import annotations

import select
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from pwnlib.log import getLogger
from pwnlib.tubes.remote import remote
from pwnlib.util import packing

log = getLogger(__name__)

# Frame types from RFC 6455. websocket-client has them too, but importing it is slow
OPCODE_TEXT   = 1
OPCODE_BINARY = 2
OPCODE_CLOSE  = 8
OPCODE_PING   = 9
OPCODE_PONG   = 10

class websockettube(remote):
    r"""Creates a WebSocket connection to a ``ws://`` or ``wss://`` URL.

    The connection is opened by :class:`pwnlib.tubes.remote.remote`, so
    :attr:`.context.proxy` and the timeouts work the same way.

    Every :meth:`.tube.send` is sent as one message. A :meth:`.tube.recv` returns
    data of one message, but a long message may need more than one call.
    Pings of the server are answered while receiving.

    Arguments:
        url(str): The URL to connect to.
        headers(dict): Additional HTTP headers for the handshake.
        cookie(str): Value of the ``Cookie`` header.
        origin(str): Value of the ``Origin`` header. Derived from the URL by default.
        host(str): Value of the ``Host`` header. Derived from the URL by default.
        subprotocols(list): Subprotocols to offer to the server.
        binary(bool): Send binary messages if :const:`True`, text messages if :const:`False`.
            By default valid UTF-8 is sent as text and everything else as binary,
            so set it if the server accepts only one of them. Can be changed later
            through the attribute of the same name.
        ws_args(dict): More named arguments for ``websocket.WebSocket.connect``,
            such as ``suppress_origin``.
        kwargs: Passed on to :class:`pwnlib.tubes.remote.remote`, for example
            ``timeout``, ``ssl_context`` or ``sni``.

    Attributes:
        ws: The underlying ``websocket.WebSocket``, which has the ``headers`` and
            the ``subprotocol`` the server answered with.
        close_code(int): Status code the server closed the connection with, if any.
        close_reason(bytes): Reason the server closed the connection with.

    Examples:

        >>> r = websockettube(url)
        >>> r.send(b'hello')
        >>> r.recv()
        b'hello'
        >>> r.send(b'\xff\x00')
        >>> r.recvn(1), r.recvn(1)
        (b'\xff', b'\x00')
        >>> r.recv(timeout=0.1)
        b''

        The server can tell why it closes the connection.

        >>> r.send(b'exit')
        >>> r.recv()
        Traceback (most recent call last):
        ...
        EOFError
        >>> r.close_code, r.close_reason
        (4000, b'bye')

        The echo server used here answers with the request when asked for ``/request``.

        >>> r = websockettube(url + '/request', headers={'X-Team': 'pwn'}, cookie='admin=1',
        ...                   origin='http://a.test', host='b.test', subprotocols=['chat'])
        >>> request = r.recv().splitlines()
        >>> [line in request for line in (b'X-Team: pwn', b'Cookie: admin=1',
        ...     b'Origin: http://a.test', b'Host: b.test', b'Sec-WebSocket-Protocol: chat')]
        [True, True, True, True, True]
        >>> r.ws.subprotocol
        'chat'
        >>> r.close(1001, b'going away')

        If the server refuses the handshake, an exception is raised.

        >>> websockettube(url + '/forbidden')
        Traceback (most recent call last):
        ...
        PwnlibException: WebSocket handshake with ws://.../forbidden failed: Handshake status 403 Forbidden...
    """

    def __init__(self, url: str, headers: dict[str, str] | None = None, cookie: str | None = None,
                 origin: str | None = None, host: str | None = None,
                 subprotocols: list[str] | None = None, binary: bool | None = None,
                 ws_args: dict[str, Any] | None = None, **kwargs: Any) -> None:
        # Deferred import to save startup time
        import websocket

        parts = urlsplit(url)
        if parts.scheme not in ('ws', 'wss') or not parts.hostname:
            log.error('Not a ws:// or wss:// URL: %r', url)
        tls = parts.scheme == 'wss'

        self.binary = binary
        self.close_code: int | None = None
        self.close_reason = b''
        self._message = memoryview(b'')     # What is left of the last message
        self._deadline = 0.0
        self._send_lock = threading.RLock()  # A pong must not end up inside of another frame
        # Keeps incomplete frames until the rest arrives
        self._frames = websocket.frame_buffer(self._recv_bytes, True)

        super().__init__(parts.hostname, parts.port or (443 if tls else 80), ssl=tls, **kwargs)

        self.ws = websocket.WebSocket()
        try:
            # Following a redirect would open a new connection without context.proxy
            self.ws.connect(url, socket=self.sock, header=headers or {}, cookie=cookie, origin=origin,
                            host=host, subprotocols=subprotocols, redirect_limit=0, **(ws_args or {}))
        except Exception as e:
            super().close()
            self.error('WebSocket handshake with %s failed: %s', url, e)
        # Older versions of websocket-client return the redirect instead of raising
        if self.ws.status != 101:
            super().close()
            self.error('%s redirects to %s', url, self.ws.headers.get('location'))

    def _recv_bytes(self, size: int) -> bytes:
        """Reads a piece of a frame. Called by ``self._frames``."""
        # select() does not know about data which is already decrypted
        decrypted = hasattr(self.sock, 'pending') and self.sock.pending()
        if not decrypted and not self.closed['recv']:
            timeout = max(0, self._deadline - time.time())
            if not select.select([self.sock], [], [], timeout)[0]:
                raise TimeoutError

        data = super().recv_raw(size)
        if data is None:
            raise TimeoutError
        return data

    def _fill_message(self) -> bool:
        """Receives frames until there is data. Returns False on a timeout."""
        from websocket import WebSocketProtocolException

        self._deadline = time.time() + (self.maximum if self.timeout is None else self.timeout)
        while not self._message:
            try:
                frame = self._frames.recv_frame()
            except TimeoutError:
                return False
            except WebSocketProtocolException as e:
                self.warning('Closing the WebSocket, the server sent a bad frame: %s', e)
                self.close(1002)
                raise EOFError
            assert isinstance(frame.data, bytes)    # It is only a string when sending

            if frame.opcode == OPCODE_PING:
                self._try_send_frame(frame.data, OPCODE_PONG)
            elif frame.opcode == OPCODE_CLOSE:
                if frame.data:
                    self.close_code = packing.u16(frame.data[:2], endian='big')
                    self.close_reason = frame.data[2:]
                self.info('Server closed the WebSocket: code %s, reason %r', self.close_code, self.close_reason)
                self.close(self.close_code or 1000)
                raise EOFError
            elif frame.opcode != OPCODE_PONG:
                # Parts of a fragmented message are returned as they arrive
                self._message = memoryview(frame.data)
        return True

    def recv_raw(self, numb: int, *a: Any) -> bytes | None:
        if not self._fill_message():
            return None
        data = bytes(self._message[:numb])
        self._message = self._message[numb:]
        return data

    def can_recv_raw(self, timeout: float) -> bool:
        """
        Tests:

            >>> r = websockettube(url)
            >>> r.can_recv_raw(timeout=0)
            False
            >>> r.ping()
            >>> r.send(b'')
            >>> r.can_recv_raw(timeout=0.1)
            False
            >>> r.send(b'ab')
            >>> r.can_recv_raw(timeout=1)
            True
            >>> r.recv_raw(1)
            b'a'
            >>> r.can_recv_raw(timeout=0)
            True
        """
        try:
            with self.local(timeout):
                return self._fill_message()
        except EOFError:
            return False

    def settimeout_raw(self, timeout: float | None) -> None:
        # With 0 the socket would be non-blocking, also for a thread that is sending
        super().settimeout_raw(timeout if timeout is None else max(timeout, 0.01))

    def _send_frame(self, data: bytes, opcode: int) -> None:
        from websocket import ABNF

        frame = ABNF.create_frame(data, opcode).format()
        with self._send_lock:
            if self.closed['send']:
                raise EOFError
            try:
                self.sock.sendall(frame)
            except OSError as e:
                # The frame may be sent in part, so nothing can follow it
                self.closed['send'] = True
                if isinstance(e, TimeoutError):
                    raise
                raise EOFError

    def _try_send_frame(self, data: bytes, opcode: int) -> None:
        """Sends a pong or a close frame. Gives up after a second if the server does not read."""
        if not self._send_lock.acquire(timeout=1):
            return
        try:
            self.settimeout_raw(1)
            self._send_frame(data, opcode)
            self.settimeout_raw(self.timeout)
        except (EOFError, OSError):
            pass
        finally:
            self._send_lock.release()

    def send_raw(self, data: bytes) -> None:
        binary = self.binary
        if binary is None:
            try:
                data.decode('utf-8')
                binary = False
            except UnicodeDecodeError:
                binary = True
        self._send_frame(data, OPCODE_BINARY if binary else OPCODE_TEXT)

    def ping(self, data: bytes = b'') -> None:
        """Sends a ping with up to 125 bytes of data. The answer is not reported."""
        self._send_frame(data, OPCODE_PING)

    def _send_close(self, code: int, reason: bytes) -> None:
        self._try_send_frame(packing.p16(code, endian='big') + reason, OPCODE_CLOSE)
        self.closed['send'] = True

    def shutdown_raw(self, direction: str) -> None:
        # A close frame is the WebSocket way to say that no more data will be sent
        if direction == 'send':
            self._send_close(1000, b'')
        self.closed[direction] = True

        if all(self.closed.values()):
            self.close()

    def close(self, code: int = 1000, reason: bytes = b'') -> None:
        """Closes the connection without waiting for the server to answer.

        Arguments:
            code(int): Status code to give to the server.
            reason(bytes): Reason to give to the server, up to 123 bytes.
        """
        if getattr(self, 'sock', None):
            self._send_close(code, reason)
        super().close()
