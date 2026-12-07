import struct
from io import TextIOBase
from typing import Any, TypeVar

from pwnlib.util.c_primitives.c_base import (
    BitField,
    BytesLike,
    Layout,
    OSFingerprint,
    PwnValue,
)
from pwnlib.util.packing import unpack


class CInt(PwnValue):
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

        # the bitfield is shared with every other integer placed in the same field,
        # only check that it fits in this integer
        bitstart = bitfield.start
        bitlen = bitfield.length
        if bitstart < 0 or bitstart >= self._len * 8:
            raise ValueError(f'{bitstart=} exceeds the integer range')
        if bitlen < 0:
            raise ValueError(f'Invalid {bitlen=}')
        if bitlen == 0:
            raise ValueError('Sorry, bitlen == 0 placement is unsupported')
        if bitstart + bitlen > self._len * 8:
            raise ValueError(f'{bitstart+bitlen=} exceeds the integer range')
        self._bitfield = bitfield

    def _get_value(self) -> int:
        """
        Read the integer on memory, narrowed down to the bitfield if there is one.
        """
        word = self._unpack_view()
        bitfield = self._bitfield
        if bitfield is not None:
            word = bitfield.extract(word)
        return word

    def _get_self(self) -> int:
        return self._get_value()

    def _copy_from(self, value: Any) -> type[Any] | None:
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
        return Layout(4, 4)

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        _, sep, _ = PwnValue._print_setup[v]
        s.write(hex(self._get_value()))
        s.write(',')
        s.write(sep)


class CChar(CInt):
    def _copy_from(self, value: Any) -> type[Any] | None:
        if isinstance(value, str):
            if len(value) != 1:
                raise ValueError(f'Only 1-char str allowed (not {value!r})')
            b = value.encode()
            if len(b) != 1:
                raise ValueError(f'{value!r} encoded to {len(b)} bytes, not 1')
            self._view[: self._len] = b
            return None
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(1, 1)

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        if self._bitfield is not None:
            # A bitfield does not hold a character, print it as an integer instead
            super()._print_to_stream(s, v, indent)
            return

        _, sep, _ = PwnValue._print_setup[v]
        if v:
            s.write(hex(self._unpack_view()))
            s.write(' ')
        s.write(repr(bytes(self._view[: self._len]))[1:])  # strips 'b'
        s.write(',')
        s.write(sep)


class CBool(CInt):
    def _copy_from(self, value: Any) -> type[Any] | None:
        if isinstance(value, bool):
            return super()._copy_from(int(value))
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(1, 1)

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        _, sep, _ = PwnValue._print_setup[v]
        word = self._get_value()
        s.write(f'{word:#x} ({bool(word)})')
        s.write(',')
        s.write(sep)


class CShort(CInt):
    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(2, 2)


class CLong(CInt):
    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if ctx.os != 'linux':
            return Layout(4, 4)
        return Layout(ctx.bits // 8, ctx.bits // 8)


class CLongLong(CInt):
    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if ctx.arch == 'i386' and ctx.os != 'windows':
            return Layout(8, 4)
        return Layout(8, 8)


class CVoidP(CInt):
    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        return Layout(ctx.bits // 8, ctx.bits // 8)


class CWCharT(CInt):
    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if ctx.os == 'windows':
            return Layout(2, 2)  # Windows use UTF-16
        return Layout(4, 4)  # Linux use UCS-4


class CFloat(PwnValue):
    _desc_fmt_: str = 'f'
    _format: str

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        super().__init__(view, ctx)
        if self._ctx.endian == 'little':
            self._format = f'<{self._desc_fmt_}'
        else:
            self._format = f'>{self._desc_fmt_}'

    def _get_self(self) -> float:
        return struct.unpack(self._format, self._view[: self._len])[0]

    def _copy_from(self, value: Any) -> type[Any] | None:
        if isinstance(value, int):
            value = float(value)
        if isinstance(value, float):
            self._view[: self._len] = struct.pack(self._format, value)
            return None
        return super()._copy_from(value)

    @classmethod
    def _calc_layout(cls, _: OSFingerprint) -> Layout:
        return Layout(4, 4)

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        _, sep, _ = PwnValue._print_setup[v]
        s.write(str(struct.unpack(self._format, self._view[: self._len])[0]))
        s.write(',')
        s.write(sep)


class CDouble(CFloat):
    _desc_fmt_: str = 'd'

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if ctx.arch == 'i386' and ctx.os != 'windows':
            return Layout(8, 4)
        return Layout(8, 8)


ScalarT = TypeVar('ScalarT', bound=PwnValue)


def mk_named_scalar(name: str, parent: type[ScalarT]) -> type[ScalarT]:
    return type(name, (parent,), {})


class ScalarType:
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
