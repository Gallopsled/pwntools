r"""
Basic C scalar types like ``int``, ``long``, etc. These
:class:`~pwnlib.util.c_primitives.c_base.PwnValue` subclasses are containers to hold
runtime memory values with customizable behaviors. Users may inherit some type and
rewrite the :meth:`~pwnlib.util.c_primitives.c_scalar.CInt._print_to_stream` to render
number object into string in a different style. Please scroll down to view detailed
scalar type definitions. Some edge cases are covered by following doctests.

.. note::
    AVR and MSP430 are not modelled, you may get wrong results setting context with
    them.

Coverage tests:
    Tests for big endian float:

    >>> from pwnlib.util.c_primitives import *
    >>> from pwnlib.context import context
    >>> with context.local(arch='mips', endian='big'):
    ...     big_endian = CDouble()
    ...     big_endian._copy_from(1.5)
    ...     print(bytes(big_endian))
    b'?\xf8\x00\x00\x00\x00\x00\x00'

    Tests for Windows/Apple ``long``, ``long long``, ``void *``, ``double``
    and ``wchar_t``:

    >>> def print_layout():
    ...     ctx = PwnValue._get_fingerprint(None)
    ...     u = lambda layout: (layout.size, layout.align)
    ...     print(
    ...         u(ScalarType.long._get_layout(ctx)),
    ...         u(ScalarType.longlong._get_layout(ctx)),
    ...         u(ScalarType.void_p._get_layout(ctx)),
    ...         u(ScalarType.wchar_t._get_layout(ctx)),
    ...         u(ScalarType.double._get_layout(ctx)),
    ...     )
    >>> with context.local(arch='i386', os='linux'):
    ...     print_layout()
    (4, 4) (8, 4) (4, 4) (4, 4) (8, 4)
    >>> with context.local(arch='amd64', os='linux'):
    ...     print_layout()
    (8, 8) (8, 8) (8, 8) (4, 4) (8, 8)
    >>> with context.local(arch='i386', os='windows'):
    ...     print_layout()
    (4, 4) (8, 8) (4, 4) (2, 2) (8, 8)
    >>> with context.local(arch='amd64', os='windows'):
    ...     print_layout()
    (4, 4) (8, 8) (8, 8) (2, 2) (8, 8)
    >>> with context.local(arch='arm', os='darwin'):
    ...     print_layout()
    (4, 4) (8, 4) (4, 4) (4, 4) (8, 4)
    >>> with context.local(arch='aarch64', os='darwin'):
    ...     print_layout()
    (8, 8) (8, 8) (8, 8) (4, 4) (8, 8)

    Tests triggering defensive traps in __init__ (they should never be triggered
    when constructing any object as they should be probed by CStruct):

    >>> from pwnlib.util.c_primitives.helpers import BitField
    >>> CInt(b'\x00' * 4, bitfield=BitField(0, 0))
    Traceback (most recent call last):
    ...
    ValueError: Sorry, bitlen == 0 placement is unsupported
    >>> CInt(b'\x00' * 4, bitfield=BitField(30, 4))
    Traceback (most recent call last):
    ...
    ValueError: bitstart+bitlen=34 exceeds the integer range
    >>> broken = BitField(0, 4)
    >>> broken.start = -1
    >>> CInt(b'\x00' * 4, bitfield=broken)
    Traceback (most recent call last):
    ...
    ValueError: bitstart=-1 exceeds the integer range
    >>> broken = BitField(0, 4)
    >>> broken.length = -1
    >>> CInt(b'\x00' * 4, bitfield=broken)
    Traceback (most recent call last):
    ...
    ValueError: Invalid bitlen=-1
"""

import struct
from collections.abc import Callable
from io import TextIOBase
from typing import Any, TypeVar, overload

from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.helpers import (
    BitField,
    BytesLike,
    Layout,
    OSFingerprint,
    _align_up,
)
from pwnlib.util.packing import unpack


class CInt(PwnValue):
    r"""
    Represents ``int`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    For signed ``int``, please use
    :attr:`~pwnlib.util.c_primitives.c_scalar.ScalarType.int`.

    Dirty hacks:
        Scalar sizes follow the C data model, but some targets align 8-byte
        scalars differently:

        * i386 SysV (non-Windows) and Apple armv7 (APCS-GNU) align ``double``
          and ``long long`` to 4 bytes; i386 Windows (MSVC) uses 8.
        * Windows is LLP64: ``long`` is 4 bytes even on x64.
        * Windows ``wchar_t`` is UTF-16 (2 bytes); Unix uses UCS-4 (4 bytes).

        Refs:
            * i386 ``double``/``long long`` alignment 4:
              https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/X86.h#L459
            * ARM APCS ``double``/``long long`` alignment 4:
              https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/ARM.cpp#L72
            * Windows data model (LLP64, ``wchar_t``):
              https://learn.microsoft.com/en-us/cpp/cpp/data-type-ranges

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing the scalar. Set to ``None`` to capture
             context when initializing.
        bitfield: The bitfield description attached to the integer when constructing
                  a struct. Note the checks are performed when calculating the layout
                  of the struct, so the checks here should never be triggered.

    Examples:
        A regular ``int`` with 4-byte storage:

        >>> buf = bytearray(4)
        >>> val = ScalarType.int(memoryview(buf))
        >>> val
        0x0
        >>> val._copy_from(-1)
        >>> val == -1
        True
        >>> val
        -0x1
        >>> int(val)
        4294967295
        >>> buf
        bytearray(b'\xff\xff\xff\xff')
        >>> val._copy_from(0x99)
        >>> val == 0x99
        True
        >>> int(val)
        153
        >>> buf
        bytearray(b'\x99\x00\x00\x00')

        An ``int`` with bitfield set:

        >>> from pwnlib.util.c_primitives.helpers import *
        >>> valb = CInt(memoryview(buf), bitfield=BitField(4, 12))
        >>> valb
        0x9
        >>> valb._copy_from(0xaaa)
        >>> valb._copy_from(0xaaaa)
        Traceback (most recent call last):
        ...
        ValueError: value=43690 is out of [0, 4095]
        >>> val
        0xaaa9
        >>> int(valb)
        2730
    """

    _bitfield: BitField | None
    """
    The bitfield this integer is placed in, or ``None`` if the whole integer is the
    value.
    """
    _sign_: bool = False
    """
    Mark the scalar type is signed or unsigned. By default all types are unsigned.
    Note that this flag only effects string output, ``int(self)`` is always unsigned.
    """
    _negative_mask: int

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
        bitfield: BitField | None = None,
    ) -> None:
        super().__init__(view, ctx)
        if bitfield is None:
            self._bitfield = None
            self._negative_mask = 1 << ((self._pv_len * 8) - 1)
            return

        # These checks should never be triggered, they are checked in
        # CStruct._calc_layout and then the instance is generated
        bitstart = bitfield.start
        bitlen = bitfield.length
        if bitstart < 0 or bitstart >= self._pv_len * 8:
            raise ValueError(f'{bitstart=} exceeds the integer range')
        if bitlen < 0:
            raise ValueError(f'Invalid {bitlen=}')
        if bitlen == 0:
            raise ValueError('Sorry, bitlen == 0 placement is unsupported')
        if bitstart + bitlen > self._pv_len * 8:
            raise ValueError(f'{bitstart+bitlen=} exceeds the integer range')
        if self._pv_ctx.endian == 'big':
            # Big endian targets allocates bitfield from MSB, but decodes word
            # from LSB, so a conversion is needed. Since big endian are not common,
            # we create a new bitfield here as work around.
            be_start = self._pv_len * 8 - bitfield.start - bitfield.length
            bitfield = BitField(be_start, bitfield.length)
        self._bitfield = bitfield
        self._negative_mask = 1 << (bitfield.length - 1)

    def _get_self(self) -> int:
        """
        For integer types, user expects to get an ``int`` when accessing the member.
        Note that as :class:`~pwnlib.util.c_primitives.c_scalar.CBool` may hold 1 byte
        instead of 1 bit, so ``int`` should be returned instead of ``bool``.
        """
        word = self._unpack_view()
        bitfield = self._bitfield
        if bitfield is not None:
            word = bitfield.extract(word)
        return word

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, an int, or an object of the same type.
        :class:`~pwnlib.util.c_primitives.c_scalar.CInt` obviously accepts integer to
        write into the underlying buffer.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, int):
            bitfield = self._bitfield
            if bitfield is None:
                self._pack_view(value)
            else:
                self._pack_view(bitfield.insert(self._unpack_view(), value))
            return None

        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        # 32-bit int is assumed; AVR/MSP430 are not modelled.
        return Layout(4, 4)

    def _get_self_maybe_signed(self) -> int:
        val = self._get_self()
        if self._sign_ and val & self._negative_mask:
            if self._bitfield is None:
                val -= 1 << (self._pv_len * 8)
            else:
                val -= 1 << (self._bitfield.length)
        return val

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        s.write(hex(self._get_self_maybe_signed()))

    def __int__(self) -> int:
        return self._get_self()

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, int):
            return self._get_self_maybe_signed() == value or self._get_self() == value
        return super().__eq__(value)


class CChar(CInt):
    """
    Represents ``char`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.

    Define ``char`` unsigned here.

    Examples:
        >>> char = CChar(b'P')
        >>> char
        0x50 'P'
        >>> print(char)
        'P'
        >>> char == 'P'
        True
        >>> char == b'P'
        True
        >>> CChar()
        0x0 '\\x00'

        Bitfield char will not display character.

        >>> CChar(b'P', bitfield=BitField(4, 4))
        0x5
    """

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(1, 1)

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        if self._bitfield is not None:
            # A bitfield does not hold a character, print it as an integer instead
            super()._print_to_stream(s, v, indent)
            return

        if v:
            s.write(hex(self._get_self_maybe_signed()))
            s.write(' ')
        s.write(repr(bytes(self._pv_view[: self._pv_len]))[1:])  # strips 'b'

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, str) and len(value.encode(errors='ignore')) == 1:
            return bytes(self) == value.encode()
        return super().__eq__(value)


class CBool(CInt):
    """
    Represents ``bool`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.

    Examples:
        >>> from pwnlib.util.c_primitives import mk_anonymous_carray
        >>> buf = bytearray(b'X')
        >>> boolarr = mk_anonymous_carray(CBool, 1)(memoryview(buf))
        >>> print(boolarr)
        [0x58 (True)]
        >>> boolarr[0] = True
        >>> print(boolarr)
        [0x1 (True)]
        >>> boolarr[0] = False
        >>> print(boolarr)
        [0x0 (False)]
        >>> boolarr[0] = 0x50
        >>> 0x50 in boolarr, True in boolarr, False in boolarr
        (True, True, False)
    """

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, a bool, or an object of the same type.
        :class:`~pwnlib.util.c_primitives.c_scalar.CBool` can accept a boolean and
        write ``1`` or ``0`` to the underlying buffer.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, bool):
            return super()._copy_from(int(value))
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(1, 1)

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        word = self._get_self_maybe_signed()
        s.write(f'{word:#x} ({bool(word)})')

    def __bool__(self) -> bool:
        return bool(self._get_self())

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, bool):
            return bool(self) == value
        return super().__eq__(value)


class CShort(CInt):
    """
    Represents ``short`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    For signed ``short``, please use
    :attr:`~pwnlib.util.c_primitives.c_scalar.ScalarType.short`.
    """

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(2, 2)


class CLong(CInt):
    """
    Represents ``long`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    For signed ``long``, please use
    :attr:`~pwnlib.util.c_primitives.c_scalar.ScalarType.long`.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # Windows is LLP64; see CInt "Dirty hacks".
        size = 4 if ctx.os == 'windows' else ctx.bits // 8
        align = 4 if ctx.os == 'windows' else ctx.bits // 8
        return Layout(size, align)


class CLongLong(CInt):
    """
    Represents ``long long`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    For signed ``long long``, please use
    :attr:`~pwnlib.util.c_primitives.c_scalar.ScalarType.longlong`.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # fmt: off
        if (ctx.arch == 'i386' and ctx.os != 'windows') or \
            (ctx.arch in ('arm', 'thumb') and ctx.os == 'darwin'):
            # 4-byte case; see CInt "Dirty hacks".
            align = 4
        else:
            align = 8
        # fmt: on
        return Layout(8, align)


class CVoidP(CInt):
    """
    Represents any pointer in C. Since pointers can not be dereferenced here,
    distinguishing different pointer types is meaningless. The scalar instance
    can hold a number, or access the number through the underlying buffer with
    bitfield convention. Pointers are treated as unsigned numbers.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # Pointer width follows context.bits; AVR is not modelled.
        return Layout(ctx.bits // 8, ctx.bits // 8)


class CWCharT(CInt):
    """
    Represents ``wchar_t`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.

    Define ``wchar_t`` unsigned here.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if ctx.os == 'windows':
            return Layout(2, 2)  # Windows use UTF-16
        return Layout(4, 4)  # Linux use UCS-4


class CFloat(PwnValue):
    """
    Represents ``float`` keyword in C.

    .. note::
        The ``float`` type in Python is 64-bit floating-point number, so setting
        :class:`~pwnlib.util.c_primitives.c_scalar.CFloat` with Python ``float`` is
        inaccurate.

    Examples:
        >>> from pwnlib.util.c_primitives import mk_anonymous_carray
        >>> buf = bytearray(bytes.fromhex('00 00 c0 3e'))
        >>> fl = CFloat(memoryview(buf))
        >>> fl
        0.375
        >>> floats = mk_anonymous_carray(CFloat, 1)(memoryview(buf))
        >>> floats[0] = 35
        >>> print(floats)
        [35.0]
        >>> 35 in floats
        True
        >>> floats[0] = 1.25
        >>> print(floats)
        [1.25]
        >>> floats[0] = bytes.fromhex('00007ac2')
        >>> print(floats)
        [-62.5]
        >>> -62 in floats
        False
        >>> -62.5 in floats
        True
        >>> b'\\x00\\x00\\x7a\\xc2' in floats
        True
        >>> floats[0] = 3.0266874179647486e+267
        Traceback (most recent call last):
        ...
        OverflowError: float too large to pack with f format
    """

    _desc_fmt_: str = 'f'
    _format: str

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        super().__init__(view, ctx)
        if self._pv_ctx.endian == 'little':
            self._format = f'<{self._desc_fmt_}'
        else:
            self._format = f'>{self._desc_fmt_}'

    def _get_self(self) -> float:
        """
        Accessing float member should get a float.
        """
        return struct.unpack(self._format, self._pv_view[: self._pv_len])[0]

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, a float, or an object of the same type.
        :class:`~pwnlib.util.c_primitives.c_scalar.CFloat` accepts a float and convert
        it to bytes with :func:`~struct.pack`, then write these bytes into the
        underlying buffer.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, int):
            value = float(value)
            # fall through
        if isinstance(value, float):
            self._pv_view[: self._pv_len] = struct.pack(self._format, value)
            return None
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(4, 4)

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        s.write(str(float(self)))

    def __float__(self) -> float:
        return self._get_self()

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, float):
            return float(self) == value
        if isinstance(value, int):
            return float(self) == float(value)
        return super().__eq__(value)


class CDouble(CFloat):
    """
    Represents ``double`` keyword in C.

    Examples:
        Python use 64-bit floating-point number, exactly matchs ``double``.

        >>> double = CDouble()
        >>> double._copy_from(3.0266874179647486e+267)
        >>> double == 3.0266874179647486e+267
        True
    """

    _desc_fmt_: str = 'd'

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # fmt: off
        if (ctx.arch == 'i386' and ctx.os != 'windows') or \
            (ctx.arch in ('arm', 'thumb') and ctx.os == 'darwin'):
            # 4-byte case; see CInt "Dirty hacks".
            align = 4
        else:
            align = 8
        # fmt: on
        return Layout(8, align)


#: The parent scalar type used to create a named scalar.
ScalarT = TypeVar('ScalarT', bound=PwnValue)


def mk_named_cscalar(
    name: str,
    parent: type[ScalarT],
    sign: bool = False,
    print_func: Callable[[Any, TextIOBase, bool, int], None] | None = None,
    align: int = 0,
) -> type[ScalarT]:
    """
    Factory function to create a new scalar type.

    Arguments:
        name: The name of the new scalar type.
        parent: Parent type of the new type.
        sign: Is the type signed or unsigned.
        print_func: An optional function to tell how the type should be printed,
                    overriding the original ``_print_to_stream``.
        align: An optional specified alignment for the type.

    Returns:
        Generated new type.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> def print_pid(self, s, v, i):
        ...     s.write(repr(int(self)))
        ...
        >>> pid_t = mk_named_cscalar('pid_t', ScalarType.int, True, print_pid)
        >>> pid = pid_t()
        >>> pid._copy_from(1337)
        >>> pid
        1337
    """
    members: dict[str, Any] = {'_sign_': sign}
    if print_func:
        members['_print_to_stream'] = print_func
    if align:
        members['_align_'] = align
    return type(name, (parent,), members)


class ScalarType:
    """
    This class lists basic C scalar types. Types from ``ctypes`` is not reliable
    because on some archs, ``c_longlong is c_long``, which means we have no way to
    distinguish it to calculate correct size when crossing architecture.
    This class provides common aliases of types to help users write them easily.

    The names are gathered by looking up keywords and including ``stdint.h`` and
    ``stddef.h``.
    """

    bool = mk_named_cscalar('bool', CBool, False)

    char = mk_named_cscalar('char', CChar, False)
    byte = mk_named_cscalar('byte', CChar, False)
    schar = mk_named_cscalar('schar', CChar, True)
    uchar = mk_named_cscalar('uchar', CChar, False)
    int8_t = mk_named_cscalar('int8_t', CChar, True)
    uint8_t = mk_named_cscalar('uint8_t', CChar, False)
    i8 = mk_named_cscalar('i8', CChar, True)
    u8 = mk_named_cscalar('u8', CChar, False)

    short = mk_named_cscalar('short', CShort, True)
    word = mk_named_cscalar('word', CShort, False)
    ushort = mk_named_cscalar('ushort', CShort, False)
    int16_t = mk_named_cscalar('int16_t', CShort, True)
    uint16_t = mk_named_cscalar('uint16_t', CShort, False)
    i16 = mk_named_cscalar('i16', CShort, True)
    u16 = mk_named_cscalar('u16', CShort, False)

    int = mk_named_cscalar('int', CInt, True)
    dword = mk_named_cscalar('dword', CInt, False)
    unsigned = mk_named_cscalar('unsigned', CInt, False)
    uint = mk_named_cscalar('uint', CInt, False)
    int32_t = mk_named_cscalar('int32_t', CInt, True)
    uint32_t = mk_named_cscalar('uint32_t', CInt, False)
    i32 = mk_named_cscalar('i32', CInt, True)
    u32 = mk_named_cscalar('u32', CInt, False)

    float = mk_named_cscalar('float', CFloat)

    long = mk_named_cscalar('long', CLong, True)
    ulong = mk_named_cscalar('ulong', CLong, False)

    void_p = mk_named_cscalar('void_p', CVoidP, False)
    size_t = mk_named_cscalar('size_t', CVoidP, False)
    ssize_t = mk_named_cscalar('ssize_t', CVoidP, True)
    ptrdiff_t = mk_named_cscalar('ptrdiff_t', CVoidP, True)

    longlong = mk_named_cscalar('longlong', CLongLong, True)
    qword = mk_named_cscalar('qword', CLongLong, False)
    ulonglong = mk_named_cscalar('ulonglong', CLongLong, False)
    int64_t = mk_named_cscalar('int64_t', CLongLong, True)
    uint64_t = mk_named_cscalar('uint64_t', CLongLong, False)
    i64 = mk_named_cscalar('i64', CLongLong, True)
    u64 = mk_named_cscalar('u64', CLongLong, False)

    double = mk_named_cscalar('double', CDouble)

    wchar_t = mk_named_cscalar('wchar_t', CWCharT, False)


def _mk_unaligned_int(size: int) -> type[CInt]:
    """
    This is an internal factory function to generate types for integers with
    overflowed bitfields. This happens when a bitfield in a packed (or APCS)
    struct crosses the integer boundary, or when a bitfield's declared-type
    container does not fit inside the enclosing struct (e.g. i386
    ``unsigned long long f:26`` has sizeof(struct) == 4).  For example, the
    member ``b`` in a struct defined with
    ``struct __attribute__((packed)) { int a: 4; int b: 29; };`` actually takes
    5-byte room instead of 4.

    Arguments:
        size: Passed into closure for a desired layout size.

    Returns:
        The generated unaligned scalar type.
    """

    def _closure(_cls, _ctx: OSFingerprint) -> Layout:
        return Layout(size, 1)

    type_name = f'unaligned{size * 8}_t'
    return type(type_name, (CInt,), {'_calc_layout': classmethod(_closure)})


# 9 == sizeof(long long) + one byte of starting offset; standard C integer
# bitfields cannot need more than that.
UNALIGNED_TYPES: dict[int, type[CInt]] = {
    size: _mk_unaligned_int(size) for size in range(1, 10)
}
"""
SysV bitfields may cross the declared type, or use fewer bytes than ``sizeof(type)``
when the type overhangs the enclosing struct in a packed struct. In those cases the
remaining space may be insufficient to hold the type specified by user, or the type
specified by user can not cover required bitfield, thus these unaligned
:class:`~pwnlib.util.c_primitives.c_scalar.CInt` provide a work arround to cover any
required bitfield.

The largest is ``8 + 1`` bytes for an unaligned ``int64_t``; the smallest is ``1``
for a packed bitfield.

Examples:
    >>> overflowed = mk_anonymous_cstruct([
    ...     ('a', (ScalarType.int, 4)),
    ...     ('b', (ScalarType.int, 29))
    ... ], True)
    >>> type(overflowed()._pv_components['b']).__name__
    'unaligned40_t'
    >>> too_small = mk_anonymous_cstruct([('a', (ScalarType.int64_t, 4))], True)
    >>> type(too_small()._pv_components['a']).__name__
    'unaligned8_t'
"""
