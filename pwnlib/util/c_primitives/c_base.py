from __future__ import annotations

import builtins
from enum import Enum
from io import StringIO, TextIOBase
from typing import Any, Generic, TypeAlias, TypeVar, overload

from pwnlib.context import context
from pwnlib.util.packing import _need_bytes, pack, unpack

CompCType: TypeAlias = type['PwnType']
CType: TypeAlias = 'BaseCType | CompCType'
BitFieldCType: TypeAlias = 'CType | tuple[BaseCType, int]'
CompCValue: TypeAlias = 'int | PwnType'
BytesLike: TypeAlias = str | bytes | bytearray
ArrayItemT = TypeVar('ArrayItemT', bound='CompCValue')


def _type(o: Any) -> str:
    """
    A helper function to get a simplified type name of an object.

    Arguments:
        o: An ``object`` or a ``type``. If ``o`` is ``object``, cast it to ``type``
        first.

    Returns:
        The simplified type name of ``o``.

    Examples:
        >>> from pwnlib.util import c_primitives
        >>> c_primitives._type('')
        'str'
        >>> c_primitives._type(str)
        'str'
    """
    if isinstance(o, type):
        return o.__name__
    return type(o).__name__


class BaseCType(Enum):
    """
    Basic C types presented in enum. Types from ``ctypes`` is not reliable because on
    x86_64, ``c_longlong is c_long``, which means we have no way to distinguish it to
    calculate correct size when crossing architecture. This enum implement functions
    to provide correct type size and alignment on each platform in a hacky way.

    The basic data types are gathered by looking up keywords and including ``stdint.h``
    and ``stddef.h``.
    """

    char = 0
    byte = 1
    schar = 2
    uchar = 3
    bool = 4
    int8_t = 5
    uint8_t = 6

    short = 0x10
    word = 0x11
    ushort = 0x12
    int16_t = 0x13
    uint16_t = 0x14

    int = 0x20
    dword = 0x21
    uint = 0x22
    int32_t = 0x23
    uint32_t = 0x24
    float = 0x25

    long = 0x30
    ulong = 0x31

    void_p = 0x40
    size_t = 0x41
    ssize_t = 0x42
    ptrdiff_t = 0x43

    longlong = 0x50
    qword = 0x51
    ulonglong = 0x52
    int64_t = 0x53
    uint64_t = 0x54
    double = 0x55

    wchar_t = 0x60

    long_double = 0x70

    @staticmethod
    def sizeof(e: BaseCType) -> builtins.int:
        """
        Returns ``sizeof(type)``. Some special sizes are confirmed via ``zig cc``
        cross compiler.

        Arguments:
            e: One of ``BaseCType`` enums.

        Returns:
            The C-level size of ``e``.
        """
        enum_type = BaseCType(e.value & 0xF0)
        match enum_type:
            case BaseCType.char:
                return 1
            case BaseCType.short:
                return 2
            case BaseCType.int:
                return 4
            case BaseCType.longlong:
                return 8
            case BaseCType.void_p:
                return context.bytes
            case BaseCType.wchar_t:
                return 2 if context.os == 'windows' else 4  # Windows use UTF-16
            case BaseCType.long_double:
                if context.arch == 'i386' and context.os == 'linux':
                    return 12
                return context.bytes * 2
            case BaseCType.long:
                if context.os == 'linux':
                    return context.bytes
                return 4  # Windows
            case _:
                raise NotImplementedError(f"sizeof '{_type(e)}' is not supported")

    @staticmethod
    def alignof(e: BaseCType) -> builtins.int:
        """
        Returns ``alignof(type)``. Some special alignments are confirmed via ``zig cc``
        cross compiler.

        Arguments:
            e: One of ``BaseCType`` enums.

        Returns:
            The C-level alignment requirement of ``e``.
        """
        if context.arch == 'i386' and context.os == 'linux':
            return min(4, BaseCType.sizeof(e))
        if e is BaseCType.long_double and context.arch == 's390x':
            return 8
        return BaseCType.sizeof(e)

    def __matmul__(self, bitlen: builtins.int) -> tuple[BaseCType, builtins.int]:
        """
        An alternative way to write bitfield. This shim converts ``BaseCType.int @ 24``
        to ``(BaseCType.int, 24)``, which may help you write shorter field descriptor
        in :class:`pwnlib.util.c_primitives.CStruct` definition.

        Arguments:
            bitlen: How many bits does the field takes.

        Returns:
            A tuple consists of the enum itself and the ``bitlen``.
        """
        return (self, bitlen)


class PwnType:
    """
    The base type of composite C types. DO NOT inherit this class when implementing
    a specific C type. Use specific class down below.

    All variables, including basic C types, are not stored with value directly. Instead,
    the component offset and size is stored, and the actual value is fetched via memory.
    Every composite type stores a ``memoryview`` object on initialization (or creates a
    buffer to construct a ``memoryview`` object) so later variables can be read
    directly on memory. In this case, setting underlying memory buffer can affect
    variable value, helping pwners write exploits painlessly.

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.

    Raises:
        ValueError: ``sizeof(view)`` is less than the size of the struct.
    """

    _32_size_cache_: int
    """
    32-bit composite type size. This field is automatically assigned when initializing
    a composite type instance.
    """
    _64_size_cache_: int
    """
    64-bit composite type size. This field is automatically assigned when initializing
    a composite type instance.
    """
    _32_align_cache_: int
    """
    32-bit composite type align. This field is automatically assigned when initializing
    a composite type instance, but if you want to override alignment, e.g., setting a
    type as ``packed``, set it to ``1`` when implementing the class.
    """
    _64_align_cache_: int
    """
    64-bit composite type align. This field is automatically assigned when initializing
    a composite type instance, but if you want to override alignment, e.g., setting a
    type as ``packed``, set it to ``1`` when implementing the class.
    """
    _buf: bytearray | None
    _view: memoryview
    _len: int

    def __init__(self, view: BytesLike | memoryview | None) -> None:
        self._len = PwnType._calc_size(self)
        if view is None:
            self._buf = bytearray(self._len)
            self._view = memoryview(self._buf)
            return

        self._buf = None
        if isinstance(view, (str, bytes, bytearray)):
            self._view = memoryview(_need_bytes(view))
        elif isinstance(view, memoryview):
            self._view = view.cast('B')
        if len(view) < self._len:
            raise ValueError(f'view is smaller than the struct ({self._len})')

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, or an object of the same type.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, (str, bytes, bytearray)):
            b = _need_bytes(value)
            if len(b) > self._len:
                raise ValueError(f'Setting bytes larger than {_type(self)}')
            self._view[:] = b.ljust(self._len, b'\x00')
        elif type(self) is type(value):
            self._view[:] = value._view[:]
        else:
            return type(value)
        return None

    @staticmethod
    def _calc_align(typ: CType) -> int:
        """
        Calculates the required align on C level of ``typ``. For basic C types, the
        align is basically equal to the size of the type. As for composite types, the
        align is the max align in members.
        """
        if isinstance(typ, BaseCType):
            return BaseCType.alignof(typ)
        align_attr = f'_{context.bits}_align_cache_'
        if hasattr(typ, align_attr):
            return getattr(typ, align_attr)
        if issubclass(typ, CStruct):
            if all(len(field) == 4 for field in typ._fields_):
                # this is a packed struct
                align = 1
            else:
                align = max(
                    PwnType._calc_align(f[1][0] if isinstance(f[1], tuple) else f[1])
                    for f in typ._fields_
                )
        elif issubclass(typ, CUnion):
            align = max(PwnType._calc_align(f[1]) for f in typ._fields_)
        elif issubclass(typ, CArray):
            if hasattr(typ, '_align_'):  # here _align_ is type-range
                align = typ._align_
            else:
                align = PwnType._calc_align(typ._type_)
        elif issubclass(typ, CEnum):
            align = PwnType._calc_align(typ._size_type_)
        else:
            raise NotImplementedError(f'Calc align on {_type(typ)} is not supported')
        setattr(typ, align_attr, align)
        return align

    @staticmethod
    def _calc_size(typ: CType | PwnType) -> int:
        """
        Calculate how many bytes does ``typ`` takes. For ``CStruct``, if coder manually
        set all struct member offsets, it is considered that the struct is packed, or
        else the struct size will align up. (The default not-packed bahavior.)
        """
        if isinstance(typ, BaseCType):
            return BaseCType.sizeof(typ)
        if not isinstance(typ, type):
            typ = type(typ)
        cache_attr = f'_{context.bits}_size_cache_'
        if hasattr(typ, cache_attr):
            return getattr(typ, cache_attr)
        if issubclass(typ, CStruct):
            struct_len = 0
            offset_table_attr = f'_offsets{context.bits}_'
            offsets: dict[str, int] = {}
            bitfield_attr = f'_bitfields{context.bits}_'
            bitfields: dict[str, tuple[int, int]] = {}

            bitstart = 0
            is64b = context.bits == 64
            for idx, field in enumerate(typ._fields_):
                field_t = field[1]
                bitlen = 0
                if isinstance(field_t, tuple):
                    bitlen = field_t[1]
                    field_t = field_t[0]
                    max_bitlen = PwnType._calc_size(field_t) * 8
                    # fmt: off
                    if bitlen == 0:
                        raise ValueError('bitlen == 0 is unsupported, '
                                         'use explicit offset instead')
                    if not isinstance(field_t, BaseCType):
                        raise ValueError('Only BaseCType supports bitfield')
                    if bitlen > max_bitlen or bitlen < 0:
                        raise ValueError(f"Field '{field[0]}' takes bits"
                                         f"more than it can hold ({bitlen} bits)")
                    # fmt: on

                    if bitstart + bitlen > max_bitlen or len(field) == 4:
                        # the previous container can't hold current bitfield
                        # or user set explicit offset
                        bitstart = 0
                    bitfields[field[0]] = (bitstart, bitlen)

                if len(field) == 4:
                    offset = field[2] if is64b else field[3]
                elif bitstart and bitlen:
                    # adjacent bitfields and they are fit in one real field
                    # bitstart != 0 ensures idx - 1 is accessible
                    prev_field = typ._fields_[idx - 1][0]
                    offset = offsets[prev_field]
                else:  # offset need to be calculated
                    f_align = PwnType._calc_align(field_t)
                    # align up struct_len
                    offset = ((struct_len + f_align - 1) // f_align) * f_align
                offsets[field[0]] = offset

                if bitlen:
                    bitstart += bitlen
                else:
                    bitstart = 0
                field_len = PwnType._calc_size(field_t)
                struct_len = max(struct_len, offset + field_len)
            setattr(typ, bitfield_attr, bitfields)
            setattr(typ, offset_table_attr, offsets)
            align = PwnType._calc_align(typ)
            size_cache = ((struct_len + align - 1) // align) * align
        elif issubclass(typ, CArray):
            if typ._count_ == 0:
                return 0
            if hasattr(typ, '_align_'):
                size_cache = typ._align_ * typ._count_
            else:
                size_cache = PwnType._calc_size(typ._type_) * typ._count_
        elif issubclass(typ, CUnion):
            max_size = max(PwnType._calc_size(field[1]) for field in typ._fields_)
            align = PwnType._calc_align(typ)
            size_cache = ((max_size + align - 1) // align) * align
        elif issubclass(typ, CEnum):
            size_cache = PwnType._calc_size(typ._size_type_)
        else:
            raise NotImplementedError(f'Calc size on {_type(typ)} is not supported')
        setattr(typ, cache_attr, size_cache)
        return size_cache

    @staticmethod
    def _print_setup(verbose: bool) -> tuple[int, str, str]:
        """
        Return ``step``, ``separator`` and ``opening_separator`` with the
        given verbosity.
        """
        if verbose:
            return 2, '\n', '\n'
        return 0, ' ', ''

    @staticmethod
    def _remove_non_verbose_tail(s: TextIOBase, v: bool) -> None:
        """
        For iterable elements, you may want to remove trailing separator for
        simplicity. E.g. when writing [1, 2], you may write '[', '1, ' and
        '2, ', then removing the trailing ', ' and add ']' back.
        """
        if not v:
            s.seek(s.tell() - 2)
            s.truncate()

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        """
        Recursively print composite itself into an IO stream.

        Arguments:
            s: The stream to write into.
            v: ``True`` if writing for ``repr``, ``False`` if writing for ``str``.
            indent: The current indentation.
        """
        raise NotImplementedError

    def __str__(self) -> str:
        with StringIO() as s:
            self._print_to_stream(s, False, 0)
            s.truncate(s.tell() - 2)  # strip comma and separator
            return s.getvalue()

    def __repr__(self) -> str:
        with StringIO() as s:
            self._print_to_stream(s, True, 0)
            s.truncate(s.tell() - 2)  # strip comma and separator
            return s.getvalue()

    def __len__(self) -> int:
        return self._len

    def __bytes__(self) -> bytes:
        return bytes(self._view)

    def __flat__(self) -> bytes:
        return bytes(self)

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, (str, bytes, bytearray)):
            return self._view == _need_bytes(value)
        if not isinstance(value, PwnType) or type(self) is not type(value):
            return False
        return self._view == value._view

    def _normalize_slice(self, s: slice) -> slice:
        """
        Normalize ``start`` and ``stop`` in the slice and reject ``step`` if not
        ``None`` so that the slice can be passed to access the underlying memory view.

        Arguments:
            s: A ``slice`` from user's code.

        Returns:
            A ``slice`` within the range of ``[0, self._len)``.

        Raises:
            ValueError: ``step`` is not ``None`` in user's slice.
            IndexError: Index in slice is illegal against underlying memory view.
        """
        if s.step is not None:
            raise ValueError(f'Slice step is not supported')
        start = s.start
        stop = s.stop
        if start is None:
            start = 0
        elif start < 0:
            start += self._len
        elif start > self._len:
            start = self._len
        if stop is None:
            stop = self._len
        elif stop < 0:
            stop += self._len
        elif stop > self._len:
            stop = self._len
        if start < 0 or stop < 0:
            raise IndexError(f'Illegal index on memoryview')
        if start >= stop:
            raise IndexError(f'Illegal access range on memoryview')
        return slice(start, stop, None)

    def _get_slice(self, subscript: Any) -> bytes | None:
        """
        A helper method to allow user to get object's underlying memory with ``slice``.

        Arguments:
            subscript: The key within ``[]`` when user tries to access ``PwnType``
                       instance.

        Returns:
            A ``bytes`` object if user is accessing ``PwnType`` with ``slice``, or else
            the ``None``.

        Raises:
            IndexError: See :func:`pwnlib.util.c_primitives.PwnType._normalize_slice`.
            ValueError: See :func:`pwnlib.util.c_primitives.PwnType._normalize_slice`.
        """
        if isinstance(subscript, slice):
            return bytes(self._view[self._normalize_slice(subscript)])
        return None

    def _set_slice(self, subscript: Any, value: Any) -> bool:
        """
        A helper method to allow user to set object's underlying memory with ``slice``
        and a buffer.

        Arguments:
            subscript: The key within ``[]`` when user tries to access ``PwnType``
                       instance.

        Returns:
            Whether the underlying memory view is set with ``value`` successfully.

        Raises:
            IndexError: See :func:`pwnlib.util.c_primitives.PwnType._normalize_slice`.
            ValueError: See :func:`pwnlib.util.c_primitives.PwnType._normalize_slice`.
                        Setting memory view with ``value`` which is incompatible with
                        ``bytes``, or ``value`` is larger than memory view.
        """
        if isinstance(subscript, slice):
            s = self._normalize_slice(subscript)

            if not isinstance(value, (bytes, bytearray, str)):
                raise ValueError(f"Can't fill memory with {_type(value)}")
            data = _need_bytes(value)
            if len(data) > s.stop - s.start:
                raise ValueError(f'Filling bytes larger than sliced memory')
            self._view[s] = data.ljust(s.stop - s.start, b'\x00')
            return True
        return False

    def _set_int_from(self, offset: int, size: int, value: Any) -> bool:
        """
        Set ``int`` field with ``BytesLike`` or ``int``.

        Arguments:
            offset: The offset of the field from ``self._view``.
            size: The size of the field.
            value: The object to assign the field.

        Returns:
            ``True`` if the field is assigned with ``value`` successfully, or ``False``
            if the type of ``value`` is incompatible.

        Raises:
            ValueError: ``value`` is larger than size of the field.
        """
        if isinstance(value, int):
            self._view[offset : offset + size] = pack(value, size * 8)
        elif isinstance(value, (str, bytes, bytearray)):
            data = _need_bytes(value)
            if len(data) > size:
                raise ValueError(f'Filling bytes larger than the field')
            self._view[offset : offset + size] = data.ljust(size, b'\x00')
        else:
            return False
        return True
