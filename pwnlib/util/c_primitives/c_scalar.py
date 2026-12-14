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
    """
    Represents ``int`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    All integers are treated as unsigned numbers.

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
        view: Existing memory view, generate memory view with given bytes, or create
              a new buffer to hold the value.
        ctx: The context when initializing the scalar. Set to ``None`` to capture
             context when initializing.
        bitfield: The bitfield description attached to the integer when constructing
                  a struct. Note the checks are performed when calculating the layout
                  of the struct, so the checks here should never be triggered.
    """

    _bitfield: BitField | None
    """
    The bitfield this integer is placed in, or ``None`` if the whole integer is the
    value.
    """

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
        bitfield: BitField | None = None,
    ) -> None:
        super().__init__(view, ctx)
        if bitfield is None:
            self._bitfield = None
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
        self._bitfield = bitfield

    def _get_self(self) -> int:
        """
        For integer types, user expects to get an ``int`` when accessing the member.
        Note that as :py:class:`CBool` may hold 1 byte instead of 1 bit, so ``int``
        should be returned instead of ``bool``.
        """
        word = self._unpack_view()
        bitfield = self._bitfield
        if bitfield is not None:
            word = bitfield.extract(word)
        return word

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, an int, or an object of the same type.
        :py:class:`CInt` obviously accepts integer to write into the underlying
        buffer.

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
        align = 4 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(4, align)

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        s.write(hex(self._get_self()))

    def __int__(self) -> int:
        return self._get_self()

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, int):
            return int(self) == value
        return super().__eq__(value)


class CChar(CInt):
    """
    Represents ``char`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    All integers are treated as unsigned numbers.
    """

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        align = 1 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(1, align)

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        if self._bitfield is not None:
            # A bitfield does not hold a character, print it as an integer instead
            super()._print_to_stream(s, v, indent)
            return

        if v:
            s.write(hex(self._unpack_view()))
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
    All integers are treated as unsigned numbers.
    """

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, a bool, or an object of the same type.
        :py:class:`CBool` can accept a boolean and write ``1`` or ``0`` to the
        underlying buffer.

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
        align = 1 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(1, align)

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        word = self._get_self()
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
    All integers are treated as unsigned numbers.
    """

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        align = 2 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(2, align)


class CLong(CInt):
    """
    Represents ``long`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # Windows is LLP64; see CInt "Dirty hacks".
        size = 4 if ctx.os == 'windows' else ctx.bits // 8
        if '_align_' in cls.__dict__:
            align = cls._align_
        elif ctx.os == 'windows':
            align = 4
        else:
            align = ctx.bits // 8
        return Layout(size, align)


class CLongLong(CInt):
    """
    Represents ``long long`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    All integers are treated as unsigned numbers.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # fmt: off
        if '_align_' in cls.__dict__:
            align = cls._align_
        elif (ctx.arch == 'i386' and ctx.os != 'windows') or \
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
        align = ctx.bits // 8 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(ctx.bits // 8, align)


class CWCharT(CInt):
    """
    Represents ``wchar_t`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    All integers are treated as unsigned numbers.
    """

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        align = 2 if ctx.os == 'windows' else 4
        align = align if '_align_' not in cls.__dict__ else cls._align_
        if ctx.os == 'windows':
            return Layout(2, align)  # Windows use UTF-16
        return Layout(4, align)  # Linux use UCS-4


class CFloat(PwnValue):
    """
    Represents ``float`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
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
        :py:class:`CFloat` accepts a float and convert it to bytes with
        :py:func:`struct.pack`, then write these bytes into the underlying buffer.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, int):
            value = float(value)
        if isinstance(value, float):
            self._pv_view[: self._pv_len] = struct.pack(self._format, value)
            return None
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        align = 4 if '_align_' not in cls.__dict__ else cls._align_
        return Layout(4, align)

    def _print_to_stream(self, s: TextIOBase, _v: bool, _indent: int) -> None:
        s.write(str(struct.unpack(self._format, self._pv_view[: self._pv_len])[0]))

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
    Represents ``double`` keyword in C. The scalar instance can hold a number, or
    access the number through the underlying buffer with bitfield convention.
    """

    _desc_fmt_: str = 'd'

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # fmt: off
        if '_align_' in cls.__dict__:
            align = cls._align_
        elif (ctx.arch == 'i386' and ctx.os != 'windows') or \
            (ctx.arch in ('arm', 'thumb') and ctx.os == 'darwin'):
            # 4-byte case; see CInt "Dirty hacks".
            align = 4
        else:
            align = 8
        # fmt: on
        return Layout(8, align)


ScalarT = TypeVar('ScalarT', bound=PwnValue)


def mk_named_scalar(
    name: str,
    parent: type[ScalarT],
    print_func: Callable[[Any, TextIOBase, bool, int], None] | None = None,
    align: int = 0,
) -> type[ScalarT]:
    """
    Factory function to create a new scalar type.

    Arguments:
        name: The name of the new scalar type.
        parent: Parent type of the new type.
        print_func: An optional function to tell how the type should be printed,
                    overriding the original ``_print_to_stream``.
        align: An optional specified alignment for the type.

    Returns:
        Generated new type.

    Examples:
        >>> from io import TextIOBase
        >>> def print_pid(self, s: TextIOBase, v: bool, i: int) -> None:
        ...     s.write(repr(int(self)))
        ...
        >>> pid_t = mk_named_scalar('pid_t', ScalarType.int, print_pid)
        >>> pid = pid_t()
        >>> pid._copy_from(1337)
        >>> pid
        1337
    """
    members: dict[str, Any] = {}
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

    bool = mk_named_scalar('bool', CBool)

    char = mk_named_scalar('char', CChar)
    byte = mk_named_scalar('byte', CChar)
    schar = mk_named_scalar('schar', CChar)
    uchar = mk_named_scalar('uchar', CChar)
    int8_t = mk_named_scalar('int8_t', CChar)
    uint8_t = mk_named_scalar('uint8_t', CChar)
    i8 = mk_named_scalar('i8', CChar)
    u8 = mk_named_scalar('u8', CChar)

    short = mk_named_scalar('short', CShort)
    word = mk_named_scalar('word', CShort)
    ushort = mk_named_scalar('ushort', CShort)
    int16_t = mk_named_scalar('int16_t', CShort)
    uint16_t = mk_named_scalar('uint16_t', CShort)
    i16 = mk_named_scalar('i16', CShort)
    u16 = mk_named_scalar('u16', CShort)

    int = mk_named_scalar('int', CInt)
    dword = mk_named_scalar('dword', CInt)
    unsigned = mk_named_scalar('unsigned', CInt)
    uint = mk_named_scalar('uint', CInt)
    int32_t = mk_named_scalar('int32_t', CInt)
    uint32_t = mk_named_scalar('uint32_t', CInt)
    i32 = mk_named_scalar('i32', CInt)
    u32 = mk_named_scalar('u32', CInt)

    float = mk_named_scalar('float', CFloat)

    long = mk_named_scalar('long', CLong)
    ulong = mk_named_scalar('ulong', CLong)

    void_p = mk_named_scalar('void_p', CVoidP)
    size_t = mk_named_scalar('size_t', CVoidP)
    ssize_t = mk_named_scalar('ssize_t', CVoidP)
    ptrdiff_t = mk_named_scalar('ptrdiff_t', CVoidP)

    longlong = mk_named_scalar('longlong', CLongLong)
    qword = mk_named_scalar('qword', CLongLong)
    ulonglong = mk_named_scalar('ulonglong', CLongLong)
    int64_t = mk_named_scalar('int64_t', CLongLong)
    uint64_t = mk_named_scalar('uint64_t', CLongLong)
    i64 = mk_named_scalar('i64', CLongLong)
    u64 = mk_named_scalar('u64', CLongLong)

    double = mk_named_scalar('double', CDouble)

    wchar_t = mk_named_scalar('wchar_t', CWCharT)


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
:py:class:`CInt` provide a work arround to cover any required bitfield.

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
