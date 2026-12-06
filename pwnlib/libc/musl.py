"""
Convenient structures and helpers specific to musl libc.
"""
from __future__ import annotations

import ctypes
from typing import Any, ClassVar

from pwnlib.context import context
from pwnlib.filepointer import _FileStructureBase, _FlagsUnionBase
from pwnlib.log import getLogger
from pwnlib.util.packing import _need_bytes, unpack

log = getLogger(__name__)

# 32-bit architectures whose ABI aligns 64-bit integers (off_t) to <= 4 bytes.
# Other 32-bit Linux ABIs (arm, thumb, mips, powerpc, riscv32, sparc, s390)
# require 8-byte alignment for 64-bit off_t.
_ARCH_32BIT_ALIGN4: frozenset[str] = frozenset({'i386', 'm68k', 'cris', 'vax'})

_SIGNED_FIELDS: frozenset[str] = frozenset({
    'fd',
    'pipe_pid',
    'lockcount',
    'mode',
    'lock',
    'lbf',
    'off',
    'shlim',
    'shcnt',
})

# Field definitions from musl src/internal/stdio_impl.h (stable since musl 1.1.24).
# Kind codes:
#   'u32' -> 4-byte unsigned / int (align 4)
#   'ptr' -> pointer / size_t / long (size=word_size, align=word_size)
#   'off' -> 64-bit off_t (always 8 bytes in musl; align=4 on i386/m68k, 8 otherwise)
_MUSL_FIELD_SPECS: tuple[tuple[str, str], ...] = (
    ('flags', 'u32'),
    ('rpos', 'ptr'),
    ('rend', 'ptr'),
    ('close', 'ptr'),
    ('wend', 'ptr'),
    ('wpos', 'ptr'),
    ('mustbezero_1', 'ptr'),
    ('wbase', 'ptr'),
    ('read', 'ptr'),
    ('write', 'ptr'),
    ('seek', 'ptr'),
    ('buf', 'ptr'),
    ('buf_size', 'ptr'),
    ('prev', 'ptr'),
    ('next', 'ptr'),
    ('fd', 'u32'),
    ('pipe_pid', 'u32'),
    ('lockcount', 'ptr'),
    ('mode', 'u32'),
    ('lock', 'u32'),
    ('lbf', 'u32'),
    ('cookie', 'ptr'),
    ('off', 'off'),
    ('getln_buf', 'ptr'),
    ('mustbezero_2', 'ptr'),
    ('shend', 'ptr'),
    ('shlim', 'off'),
    ('shcnt', 'off'),
    ('prev_locked', 'ptr'),
    ('next_locked', 'ptr'),
    ('locale', 'ptr'),
)


def _musl_layout(word_size: int, arch: str) -> tuple[dict[str, int], dict[str, int], int]:
    """Compute field sizes, byte offsets, and total sizeof for musl ``struct _IO_FILE``.

    Arguments:
        word_size(int): Pointer size in bytes (4 or 8).
        arch(str): Target architecture name from ``context.arch``.

    Returns:
        Tuple of ``(lengths, offsets, struct_size)``.
    """
    if word_size not in (4, 8):
        log.error("Unsupported word size %d for musl FileStructure (expected 4 or 8)" % word_size)

    align64 = 4 if (word_size == 4 and arch in _ARCH_32BIT_ALIGN4) else 8
    size_align = {
        'u32': (4, 4),
        'ptr': (word_size, word_size),
        'off': (8, align64),
    }

    offset = 0
    max_align = 1
    lengths: dict[str, int] = {}
    offsets: dict[str, int] = {}

    for name, kind in _MUSL_FIELD_SPECS:
        size, align = size_align[kind]
        max_align = max(max_align, align)
        rem = offset % align
        if rem:
            offset += align - rem
        offsets[name] = offset
        lengths[name] = size
        offset += size

    rem = offset % max_align
    if rem:
        offset += max_align - rem
    return lengths, offsets, offset


class IO_flags:
    """Flag bitmasks for musl ``struct _IO_FILE.flags``.

    Defined in musl `stdio_impl.h`_.

    .. _stdio_impl.h: https://git.musl-libc.org/cgit/musl/tree/src/internal/stdio_impl.h
    """
    F_PERM = 1  # Permanent stream (e.g. stdin/stdout/stderr); not freed by fclose.
    F_NORD = 4  # Reading not allowed.
    F_NOWR = 8  # Writing not allowed.
    F_EOF = 16  # End-of-file indicator.
    F_ERR = 32  # Error indicator.
    F_SVB = 64  # User-supplied buffer (setvbuf).
    F_APP = 128  # Append mode (O_APPEND).


# https://git.musl-libc.org/cgit/musl/tree/src/internal/stdio_impl.h
class _IOFileFlags_bits(ctypes.LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ("F_PERM", ctypes.c_uint8, 1),
        ("_F_UNUSED", ctypes.c_uint8, 1),
        ("F_NORD", ctypes.c_uint8, 1),
        ("F_NOWR", ctypes.c_uint8, 1),
        ("F_EOF", ctypes.c_uint8, 1),
        ("F_ERR", ctypes.c_uint8, 1),
        ("F_SVB", ctypes.c_uint8, 1),
        ("F_APP", ctypes.c_uint8, 1),
    ]

    def __str__(self) -> str:
        return " | ".join(
            name for name, *_ in self._fields_
            if not name.startswith("_") and getattr(self, name)
        )


class _IOFileFlags(_FlagsUnionBase):
    _fields_ = [
        ("_flags", ctypes.c_uint64),
        ("_flags_bits", _IOFileFlags_bits),
    ]


class FileStructure(_FileStructureBase):
    r"""
    Crafts a musl libc ``struct _IO_FILE`` (``FILE``) structure.

    Unlike glibc's ``_IO_FILE_plus`` (which dispatches I/O through a separate
    ``vtable``), musl embeds the ``read``, ``write``, ``seek``, and ``close``
    function pointers directly in ``struct _IO_FILE``. Layout and alignment
    match musl's ``src/internal/stdio_impl.h`` across 64-bit LP64 (232 bytes),
    32-bit ``i386`` (136 bytes, 4-byte ``off_t`` alignment), and 32-bit
    8-byte-aligned ABIs such as ``arm``, ``mips``, ``powerpc``, and ``riscv32``
    (144 bytes). Use ``len(fs)`` to obtain the structure size for the active
    ``context.arch``.

    Assigning an ``int`` to ``flags`` decodes musl ``F_*`` bits via
    :class:`IO_flags` bitfields, while assigning ``bytes`` stores raw bytes
    directly across the ``flags`` slot (up to ``context.bytes`` bytes);
    assigning an ``int`` again restores bitfield attribute access.

    Arguments:
        lock(int): Initial value for the ``lock`` member. Defaults to ``-1``,
            which causes musl's ``FLOCK`` / ``FFINALLOCK`` macros to skip
            locking without touching memory.

    Examples:

        Basic 64-bit construction, flags decoding, and ``flat()`` support:

        >>> context.clear(arch='amd64')
        >>> fs = musl.FileStructure()
        >>> fs.flags = musl.IO_flags.F_PERM | musl.IO_flags.F_NORD
        >>> fs.flags.F_APP = 1
        >>> fs.wbase = 0xcafebabe
        >>> fs.wpos = 0xcafebafe
        >>> fs.write = 0xdeadbeef
        >>> len(fs)
        232
        >>> flat(fs) == bytes(fs)
        True
        >>> fs
        { flags: 0x85 (F_PERM | F_NORD | F_APP)
         rpos: 0x0
         rend: 0x0
         close: 0x0
         wend: 0x0
         wpos: 0xcafebafe
         mustbezero_1: 0x0
         wbase: 0xcafebabe
         read: 0x0
         write: 0xdeadbeef
         seek: 0x0
         buf: 0x0
         buf_size: 0x0
         prev: 0x0
         next: 0x0
         fd: 0x0
         pipe_pid: 0x0
         lockcount: 0x0
         mode: 0x0
         lock: -0x1
         lbf: 0x0
         cookie: 0x0
         off: 0x0
         getln_buf: 0x0
         mustbezero_2: 0x0
         shend: 0x0
         shlim: 0x0
         shcnt: 0x0
         prev_locked: 0x0
         next_locked: 0x0
         locale: 0x0}

        Resetting ``flags`` clears individual flag bits cleanly:

        >>> fs.flags = 0
        >>> fs.flags.F_APP
        0

        Verify key field offsets on ``amd64``, ``i386``, and ``arm``:

        >>> context.clear(arch='amd64')
        >>> f64 = musl.FileStructure()
        >>> [f64.offsets[k] for k in ('rpos', 'write', 'lock', 'cookie', 'shlim')] + [len(f64)]
        [8, 72, 140, 152, 192, 232]
        >>> context.clear(arch='i386')
        >>> f32 = musl.FileStructure()
        >>> [f32.offsets[k] for k in ('rpos', 'write', 'lock', 'off', 'shlim')] + [len(f32)]
        [4, 36, 76, 88, 108, 136]
        >>> context.clear(arch='arm')
        >>> farm = musl.FileStructure()
        >>> [farm.offsets[k] for k in ('off', 'shend', 'shlim', 'locale')] + [len(farm)]
        [88, 104, 112, 136, 144]

        Big-endian targets pack the 32-bit ``unsigned flags`` field at offset 0
        followed by 4 alignment padding bytes on 64-bit, while raw ``bytes``
        values may occupy the full 8-byte slot before ``rpos``:

        >>> context.clear(arch='powerpc64')
        >>> fbe = musl.FileStructure()
        >>> fbe.flags = musl.IO_flags.F_PERM | musl.IO_flags.F_NORD
        >>> bytes(fbe)[:8]
        b'\x00\x00\x00\x05\x00\x00\x00\x00'
        >>> fbe.flags = b'12345678'
        >>> bytes(fbe)[:8]
        b'12345678'
        >>> fbe.flags = musl.IO_flags.F_PERM
        >>> fbe.flags.F_PERM
        1

        Oversized byte values and unknown field names are rejected:

        >>> context.clear(arch='i386')
        >>> ferr = musl.FileStructure()
        >>> ferr.flags = b'12345678'
        Traceback (most recent call last):
            ...
        ValueError: Value for 'flags' is 8 bytes, exceeding maximum size of 4 bytes
        >>> ferr.nonexistent = 1
        Traceback (most recent call last):
            ...
        pwnlib.exception.PwnlibException: Unknown variable 'nonexistent'
        >>> with context.local(arch='avr', bits=8):
        ...     musl.FileStructure()
        Traceback (most recent call last):
            ...
        pwnlib.exception.PwnlibException: Unsupported word size 1 for musl FileStructure (expected 4 or 8)
    """

    flags: Any
    vars_: list[str] = []
    length: dict[str, int] = {}
    _flags_fields: ClassVar[dict[str, type[_FlagsUnionBase]]] = {
        'flags': _IOFileFlags,
    }
    _strict_field_size: ClassVar[bool] = True
    _store_raw_bytes_flags: ClassVar[bool] = True

    def __init__(self, lock: int = -1) -> None:
        self.vars_ = [name for name, _ in _MUSL_FIELD_SPECS]
        self.length, self.offsets, self._struct_size = _musl_layout(
            context.bytes, context.arch
        )
        self.setdefault(lock)

    def setdefault(self, lock: int = -1) -> None:
        """Reset all members to default values.

        Arguments:
            lock(int): Initial value for ``lock`` (default ``-1``).
        """
        for name in self.vars_:
            if name == 'flags':
                self.flags = _IOFileFlags()
            elif name == 'lock':
                self.lock = lock
            else:
                setattr(self, name, 0)

    def struntil(self, v: str) -> bytes:
        r"""
        Return serialized bytes up to and including member ``v``.

        Arguments:
            v(str): Name of the final field to include.

        Examples:

            >>> context.clear(arch='amd64')
            >>> fs = musl.FileStructure()
            >>> len(fs.struntil('flags'))
            4
            >>> len(fs.struntil('wbase'))
            64
            >>> len(fs.struntil('lbf'))
            148
            >>> len(fs.struntil('cookie'))
            160
            >>> fs.struntil('does_not_exist')
            b''
            >>> context.clear(arch='arm')
            >>> farm = musl.FileStructure()
            >>> (len(farm.struntil('shend')), len(farm.struntil('shlim')), len(farm.struntil('locale')))
            (108, 120, 140)
        """
        return super().struntil(v)

    @classmethod
    def from_bytes(cls, data: bytes) -> FileStructure:
        r"""Parse a raw musl ``struct _IO_FILE`` byte sequence into a ``FileStructure``.

        Arguments:
            data(bytes): Raw bytes matching ``sizeof(struct _IO_FILE)`` for the
                current ``context.arch``.

        Examples:

            >>> context.clear(arch='amd64')
            >>> orig = musl.FileStructure()
            >>> orig.flags = musl.IO_flags.F_PERM | musl.IO_flags.F_NORD
            >>> orig.wbase = 0x401000
            >>> orig.wpos = 0x401040
            >>> orig.write = 0x7ffff7f01234
            >>> orig.fd = 1
            >>> orig.lbf = 10
            >>> raw = bytes(orig)
            >>> parsed = musl.FileStructure.from_bytes(raw)
            >>> parsed.flags.F_NORD, parsed.fd, parsed.lock, parsed.lbf
            (1, 1, -1, 10)
            >>> bytes(parsed) == raw
            True

            Round-trips raw bytes stored across the 64-bit ``flags`` slot and
            preserves alignment on 32-bit ``i386``, ``arm``, ``powerpc``, and ``powerpc64``:

            >>> for arch, expected_len in (('amd64', 232), ('i386', 136), ('arm', 144), ('powerpc', 144), ('powerpc64', 232)):
            ...     context.clear(arch=arch)
            ...     f = musl.FileStructure()
            ...     f.flags = b'abcd1234' if context.bits == 64 else b'abc\x00'
            ...     f.wpos = 0x12345678
            ...     f.off = 0x1122334455667788
            ...     f.shlim = -1
            ...     f.locale = 0xdeadbeef
            ...     raw = bytes(f)
            ...     assert len(raw) == expected_len
            ...     assert bytes(musl.FileStructure.from_bytes(raw)) == raw
            >>> context.clear(arch='amd64')
            >>> musl.FileStructure.from_bytes(b'short')
            Traceback (most recent call last):
                ...
            ValueError: Expected 232 bytes for musl FILE on amd64, got 5
        """
        raw = _need_bytes(data)
        fs = cls()
        if len(raw) != fs._struct_size:
            raise ValueError(
                f"Expected {fs._struct_size} bytes for musl FILE on {context.arch}, got {len(raw)}"
            )
        for name in fs.vars_:
            off = fs.offsets[name]
            size = fs.length[name]
            if name == 'flags' and size == 4 and fs._field_slot_size('flags') == 8:
                if raw[off + 4:off + 8] != b'\x00\x00\x00\x00':
                    setattr(fs, name, raw[off:off + 8])
                else:
                    setattr(fs, name, unpack(raw[off:off + 4], 32, sign=False))
            else:
                signed = name in _SIGNED_FIELDS
                setattr(fs, name, unpack(raw[off:off + size], size * 8, sign=signed))
        return fs

    def _ensure_flags_obj(self) -> Any:
        if isinstance(self.flags, (bytes, bytearray)):
            self.flags = 0
        return self.flags

    def stream_write(
        self,
        addr: int = 0,
        size: int = 0,
        write_fn: int | None = None,
        fd: int = 1,
    ) -> bytes:
        r"""Configure the stream to flush ``size`` bytes from ``addr`` to ``fd``.

        Matches musl's ``__stdio_write`` / ``fflush`` behavior, which invokes
        ``writev(f->fd, [{f->wbase, f->wpos - f->wbase}, ...])``.

        When ``write_fn`` is ``None``, returns ``struntil('wbase')`` so an
        existing stream (such as ``stdout``) can be updated without modifying
        its ``write`` pointer, ``fd``, or ``lock`` fields. When ``write_fn``
        is provided, sets ``self.write = write_fn`` and returns the complete
        serialized structure.

        Arguments:
            addr(int): Starting memory address to write out.
            size(int): Number of bytes to write out.
            write_fn(int | None): Optional address of ``__stdio_write`` (or
                compatible write callback).
            fd(int): Target file descriptor (default ``1`` for ``stdout``).

        Examples:

            >>> context.clear(arch='amd64')
            >>> fs = musl.FileStructure()
            >>> partial = fs.stream_write(addr=0xcafebabe, size=0x40)
            >>> len(partial)
            64
            >>> fs.wbase == 0xcafebabe and fs.wpos == 0xcafebafe and fs.wend == 0xcafebafe
            True
            >>> full = fs.stream_write(addr=0xcafebabe, size=0x40, write_fn=0x7ffff7f00000)
            >>> len(full)
            232
            >>> fs.write == 0x7ffff7f00000 and fs.fd == 1 and fs.lock == -1
            True
        """
        flags = self._ensure_flags_obj()
        flags.F_NOWR = 0
        self.wbase = addr
        self.wpos = addr + size
        self.wend = addr + size
        self.fd = fd
        self.lock = -1
        if write_fn is not None:
            self.write = write_fn
            return bytes(self)
        return self.struntil('wbase')

    def stream_read(
        self,
        addr: int = 0,
        size: int = 0,
        read_fn: int | None = None,
        fd: int = 0,
    ) -> bytes:
        r"""Configure the stream to read up to ``size`` bytes from ``fd`` into ``addr``.

        Matches musl's ``__toread`` / ``__stdio_read`` behavior, which reads
        from ``f->fd`` into ``f->buf`` (up to ``f->buf_size`` bytes).

        Arguments:
            addr(int): Destination buffer address.
            size(int): Maximum number of bytes to read.
            read_fn(int | None): Optional address of ``__stdio_read`` (or
                compatible read callback).
            fd(int): Source file descriptor (default ``0`` for ``stdin``).

        Examples:

            >>> context.clear(arch='amd64')
            >>> fs = musl.FileStructure()
            >>> payload = fs.stream_read(addr=0xcafebabe, size=0x80, read_fn=0x7ffff7f00100)
            >>> len(payload)
            232
            >>> fs.buf == 0xcafebabe and fs.buf_size == 0x80 and fs.read == 0x7ffff7f00100 and fs.fd == 0
            True
        """
        flags = self._ensure_flags_obj()
        flags.F_NORD = 0
        flags.F_EOF = 0
        self.rpos = 0
        self.rend = 0
        self.wpos = 0
        self.wbase = 0
        self.buf = addr
        self.buf_size = size
        self.fd = fd
        self.lock = -1
        if read_fn is not None:
            self.read = read_fn
        return bytes(self)

    def call(self, func: int, arg: bytes | None = None) -> bytes:
        r"""Configure the stream so ``fflush(f)`` or ``__stdio_exit()`` calls ``func(f, 0, 0)``.

        In musl's ``close_file`` (``src/stdio/__stdio_exit.c``) and ``fflush``,
        if ``f->lock < 0`` and ``f->wpos != f->wbase``, musl directly invokes
        ``f->write(f, 0, 0)``, passing the address of the ``FILE`` structure
        itself as the first argument.

        Arguments:
            func(int): Target function pointer to store in ``write``.
            arg(bytes | None): Raw bytes placed at offset 0 of the structure
                (the ``flags`` slot). Defaults to ``b'/bin/sh\x00'`` on 64-bit
                targets and ``b'sh\x00'`` on 32-bit targets.

        Examples:

            >>> context.clear(arch='amd64')
            >>> fs = musl.FileStructure()
            >>> blob = fs.call(0xdeadbeef)
            >>> len(blob)
            232
            >>> blob[:8]
            b'/bin/sh\x00'
            >>> fs.wbase == 0 and fs.wpos == 1 and fs.write == 0xdeadbeef and fs.lock == -1
            True
            >>> context.clear(arch='i386')
            >>> fs32 = musl.FileStructure()
            >>> blob32 = fs32.call(0xdeadbeef)
            >>> len(blob32)
            136
            >>> blob32[:4]
            b'sh\x00\x00'
        """
        if arg is None:
            arg = b'/bin/sh\x00' if self._field_slot_size('flags') == 8 else b'sh\x00'
        self.flags = arg
        self.wbase = 0
        self.wpos = 1
        self.write = func
        self.lock = -1
        return bytes(self)
