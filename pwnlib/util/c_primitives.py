r"""
A generic module to construct C data types with pure Python. Downstream data types may
combine basic types in ``BaseCType`` and ``CArray``, ``CStruct`` and ``CUnion`` in
this module to implement basically all C types.

This module provides some features that ``ctypes`` can not:

1. User may access composite variables with ``slice`` to fetch memory.
2. User may set composite members with ``bytes`` object.
3. Easy to layout arch-specific types or layout in packed form. e.g., layout pointer
   for 32-bit types but on 64-bit Python.
4. Directly return ``int`` on basic types.
5. Print composite types in a pwner-friendly form.

Examples:
    Now let's try to emulate a complicated composite type with the following signature:

    .. code-block:: c

        enum Token {
            NONE = 0,
            READ = 1,
            WRITE = 2,
        };

        enum __attribute__((packed)) Perm {
            R = 1,
            W = 2,
            X = 4,
        };

        typedef char Name[8];
        typedef unsigned short Scores[3];

        struct AutoHeader {
            char tag;
            enum Perm perm;
            void *cursor;
            enum Token kind;
            Name name;
        };

        struct __attribute__((packed)) ManualPair {
            unsigned short lo;
            void *target;
            unsigned int tail;
            unsigned int extra;
        };

        union Payload {
            char raw[0];
            Scores scores;
            struct ManualPair pair;
        };

        struct Packet {
            struct AutoHeader header;
            union Payload payload;
            enum Token tokens[2];
            enum Perm perm;
            void *handler;
        };

    >>> from pwnlib.util.c_primitives import *
    >>> from enum import IntEnum, IntFlag
    >>> context.clear(arch='amd64')
    >>> class Token(IntEnum):
    ...     NONE = 0
    ...     READ = 1
    ...     WRITE = 2
    ...
    >>> class Perm(IntFlag):
    ...     R = 1
    ...     W = 2
    ...     X = 4
    ...
    >>> class CToken(CEnum):
    ...     _size_type_ = BaseCType.uint
    ...     _disp_type_ = Token
    ...
    >>> class CPerm(CFlag):
    ...     _size_type_ = BaseCType.uchar
    ...     _disp_type_ = Perm
    ...
    >>> class Name(CCharArray):
    ...     _count_ = 8
    ...
    >>> class Scores(CArray):
    ...     _type_ = BaseCType.ushort
    ...     _count_ = 3
    ...
    >>> Tokens = mk_anonymous_carray(CToken, 2)
    >>> class AutoHeader(CStruct):
    ...     _fields_ = [
    ...         ('tag', BaseCType.char),
    ...         ('perm', CPerm),
    ...         ('cursor', BaseCType.void_p),
    ...         ('kind', CToken),
    ...         ('name', Name),
    ...     ]
    ...
    >>> class ManualPair(CStruct):
    ...     _fields_ = [
    ...         ('lo', BaseCType.ushort, 0, 0),
    ...         ('target', BaseCType.void_p, 2, 2),
    ...         ('tail', BaseCType.uint, 10, 10),
    ...         ('extra', BaseCType.uint, 14, 14),
    ...     ]
    ...
    >>> class Payload(CUnion):
    ...     _fields_ = [
    ...         ('raw', mk_anonymous_cchararray(0)),
    ...         ('scores', Scores),
    ...         ('pair', ManualPair),
    ...     ]
    ...
    >>> class Packet(CStruct):
    ...     _fields_ = [
    ...         ('header', AutoHeader),
    ...         ('payload', Payload),
    ...         ('tokens', Tokens),
    ...         ('perm', CPerm),
    ...         ('handler', BaseCType.void_p),
    ...     ]
    ...
    >>> pkt = Packet()
    >>> pkt.payload.pair.offsetof('tail')
    10
    >>> len(pkt.payload)
    18
    >>> len(pkt)
    72
    >>> pkt.header.tag = b'M'
    >>> pkt.header.perm = Perm.R
    >>> pkt.header.cursor = 0x1122334455667788
    >>> pkt.header.kind = Token.READ + 0xaa00
    >>> pkt.header.name = b'payload!'
    >>> pkt.payload[:2] = b'\xef\xbe'
    >>> pkt.payload['pair'].target = 0x4041424344454647
    >>> pkt.payload.pair.tail = 0x21444150
    >>> pkt.tokens[0] = Token.READ
    >>> pkt.tokens[1] = 0x99
    >>> pkt.perm = Perm.X
    >>> pkt.handler = 0x7f0643fa3f60
    >>> pkt.header[12:20] = b'PWN!\x02'
    >>> pkt
    {
      +0x0  header = {
        +0x0  tag = 0x4d,
        +0x1  perm = 0x1 <Perm.R: 1>,
        +0x8  cursor = 0x214e575055667788,
        +0x10 kind = 0x2 <Token.WRITE: 2>,
        +0x14 name = <70 61 79 6c 6f 61 64 21  |payload!|>,
      },
      +0x20 payload = {
        raw = <
          ef be 47 46 45 44 43 42 41 40 50 41 44 21 00 00  |..GFEDCBA@PAD!..|
          00 00                                            |..|
        >,
        scores = [
          [0] = 0xbeef,
          [1] = 0x4647,
          [2] = 0x4445,
        ],
        pair = {
          +0x0 lo = 0xbeef,
          +0x2 target = 0x4041424344454647,
          +0xa tail = 0x21444150,
          +0xe extra = 0x0,
        },
      },
      +0x34 tokens = [
        [0] = 0x1 <Token.READ: 1>,
        [1] = 0x99,
      ],
      +0x3c perm = 0x4 <Perm.X: 4>,
      +0x40 handler = 0x7f0643fa3f60,
    }
    >>> print(pkt)
    {{0x4d, 0x1 <Perm.R>, 0x214e575055667788, 0x2 <Token.WRITE>, <70 61 79 6c 6f 61 64 21>}, {<ef be 47 46 45 44 43 42 41 40 50 41 44 21 00 00 00 00>, [0xbeef, 0x4647, 0x4445], {0xbeef, 0x4041424344454647, 0x21444150, 0x0}}, [0x1 <Token.READ>, 0x99], 0x4 <Perm.X>, 0x7f0643fa3f60}
    >>> pkt.header = b' ' * 0x100
    Traceback (most recent call last):
    ...
    ValueError: Setting bytes larger than AutoHeader
    >>> newscore = Scores()
    >>> pkt.payload['scores'] = newscore
    >>> print(pkt.payload.raw)
    <00 00 00 00 00 00 43 42 41 40 50 41 44 21 00 00 00 00>
"""

from __future__ import annotations

import builtins
from collections import OrderedDict
from collections.abc import Iterator
from enum import Enum, Flag, IntEnum, IntFlag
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


class CArray(PwnType, Generic[ArrayItemT]):
    r"""
    A generic array to implement statments like ``int arr[3];`` in C. An array can be
    accessed with ``int`` subscript. ``slice`` is used to access underlying memory view
    object. E.g., for the definition above, write ``arr[1]`` to access second element,
    or write ``arr[4:8]`` to get bytes representation of second element.

    Examples:
        A named array with 4 ints:

        >>> from pwnlib.util.c_primitives import *
        >>> context.clear(arch='i386')
        >>> class Int4(CArray):
        ...     _type_ = BaseCType.int
        ...     _count_ = 4
        ...
        >>> buf = bytearray(32)
        >>> arr = Int4(memoryview(buf))
        >>> arr[-4] = 0x13371337
        >>> arr[5:9] = b'\xde\xad\xbe\xef'
        >>> buf[:20]
        bytearray(b'7\x137\x13\x00\xde\xad\xbe\xef\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')
        >>> bytes(arr)[:len(arr)]
        b'7\x137\x13\x00\xde\xad\xbe\xef\x00\x00\x00\x00\x00\x00\x00'
        >>> len(arr)
        16
        >>> arr
        [
          [0] = 0x13371337,
          [1] = 0xbeadde00,
          [2] = 0xef,
          [3] = 0x0,
        ]
        >>> for e in arr:
        ...     print(e)
        322376503
        3199065600
        239
        0
        >>> arr[2:6]
        b'7\x13\x00\xde'
        >>> arr[1]
        3199065600
        >>> arr[1] == arr[-3]
        True

        An anonymous array with 2 composite type elements and 8 as alignment:

        >>> anon_struct = mk_anonymous_cstruct([('k', BaseCType.char), ('v', BaseCType.ushort)])
        >>> anon_cls = mk_anonymous_carray(anon_struct, 2, 8)
        >>> anon = anon_cls()
        >>> len(anon)
        16
        >>> anon[0] = None
        Traceback (most recent call last):
        ...
        ValueError: Can't set AnonymousCStruct with NoneType
        >>> anon[0] = b'KVPR'
        >>> print(next(iter(anon)))
        {0x4b, 0x5250}
        >>> class DictLen(CStruct):
        ...     _fields_ = [
        ...         ('dict', anon_cls),
        ...         ('capacity', BaseCType.int),
        ...     ]
        ...
        >>> DictLen().offsetof('capacity')
        16
        >>> len(DictLen())
        24

        Array length can be 0, but the only way to use it is via ``CStruct``.

        >>> from pwnlib.util.packing import p64
        >>> class Chunk(CStruct):
        ...     _fields_ = [
        ...         ('prev_size', BaseCType.ulong),
        ...         ('size', BaseCType.long),
        ...         ('chunk', mk_anonymous_cchararray(0)),
        ...     ]
        ...
        >>> context.clear(arch='amd64')
        >>> buf = p64(0) + p64(0x21) + b''.ljust(0x10, b'A') + p64(0x20)
        >>> Chunk(memoryview(buf))
        {
          +0x0  prev_size = 0x0,
          +0x8  size = 0x21,
          +0x10 chunk = <
            41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41  |AAAAAAAAAAAAAAAA|
            20 00 00 00 00 00 00 00                          | .......|
          >,
        }

        Initialize a 0-size array with ``None`` or 0-size ``memoryview`` is invalid.

        >>> vararr = mk_anonymous_carray(BaseCType.int, 0)
        >>> vararr()
        Traceback (most recent call last):
        ...
        BufferError: Allocating zero-length array
        >>> vararr(memoryview(b''))
        Traceback (most recent call last):
        ...
        BufferError: Zero-length array has no writable memory
    """

    _type_: CType
    """
    The type of elements in array.
    """
    _count_: int
    """
    The count of elements in array. This value can be ``0`` if and only if the array is
    constructed with a ``memoryview``, and the length of that memoryview is not 0.
    An internal count will be calculated in that case so user still have bound
    restrictions when accessing elements.
    """
    _align_: int
    """
    Optional special align for the array.
    """
    _int_size: int
    """
    Size of the internal object (``_type_``).
    """
    _int_count: int
    """
    How many elements does the CArray contains. This may be variable as
    ``_count_`` may be set to ``0`` to indicate a variable array.
    """
    _components: list[PwnType] | None

    def __init__(self, view: BytesLike | memoryview | None = None) -> None:
        if not hasattr(self, '_type_') or not hasattr(self, '_count_'):
            raise NotImplementedError('CArray subclass must define _type_ and _count_')
        super().__init__(view)
        if self._len == 0:
            if self._buf is not None:
                raise BufferError('Allocating zero-length array')
            if len(self._view) == 0:
                raise BufferError('Zero-length array has no writable memory')

        self._int_size = PwnType._calc_size(self._type_)
        if not hasattr(self, '_align_'):
            self._align_ = self._int_size
        if self._len:
            self._int_count = self._count_
        else:
            self._len = len(self._view)
            self._int_count = self._len // self._align_

        if isinstance(self._type_, BaseCType):
            self._components = None
        else:
            step = self._align_
            assert issubclass(self._type_, PwnType)
            self._components = [
                self._type_(self._view[i * step : i * step + self._int_size])
                for i in range(self._int_count)
            ]

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: int) -> ArrayItemT: ...

    def __getitem__(self, key: Any) -> bytes | CompCValue:
        b = self._get_slice(key)
        if b is not None:
            return b
        if isinstance(key, int):
            idx = key
            if idx < 0:
                idx += self._int_count
            if idx >= self._int_count or idx < 0:
                raise IndexError(f'Illegal index on elements')
            if self._components is None:
                start = self._align_ * idx
                end = start + self._int_size
                return unpack(
                    bytes(self._view[start:end]),
                    self._int_size * 8,
                )
            # isinstance(self._components, list)
            return self._components[idx]
        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: int, value: BytesLike | CompCValue) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if self._set_slice(key, value):
            return

        if isinstance(key, int):
            idx = key
            if idx < 0:
                idx += self._int_count
            if idx >= self._int_count or idx < 0:
                raise IndexError(f'Illegal index on elements')
            if self._components is None:
                if not self._set_int_from(self._align_ * idx, self._int_size, value):
                    raise ValueError(f"Can't set int with {_type(value)}")
            else:
                # isinstance(self._components, list[PwnType])
                # a.k.a. isinstance(self._type_, PwnType)
                typ = self._components[idx]._copy_from(value)
                if typ is not None:
                    expected = self._type_
                    raise ValueError(f"Can't set {_type(expected)} with {_type(typ)}")
            return

        raise ValueError(f"Can not access array with '{_type(key)}' subscript")

    def _int_iterator(self) -> Iterator[int]:
        """
        A generator function to support iterating ``BaseCType`` ``CArray``.

        Returns:
            An iterator to iterate over underlying ``int`` values.
        """
        for i in range(self._int_count):
            off = i * self._align_
            bits = self._int_size * 8
            yield unpack(bytes(self._view[off : off + self._int_size]), bits)

    @overload
    def __iter__(self: CArray[int]) -> Iterator[int]: ...

    @overload
    def __iter__(self: CArray[ArrayItemT]) -> Iterator[ArrayItemT]: ...

    def __iter__(self) -> Iterator[CompCValue]:
        if self._components is None:
            return self._int_iterator()
        return iter(self._components)

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnType._print_setup(v)
        s.write('[')
        s.write(opening_separator)
        indent += step
        w = len(str(self._int_count))
        for i in range(self._int_count):
            s.write(' ' * indent)
            if v:
                s.write(f'[{i:<{w}}] = ')
            if self._components:
                self._components[i]._print_to_stream(s, v, indent)
            else:
                off = i * self._align_
                unpacked = unpack(
                    bytes(self._view[off : off + self._int_size]),
                    self._int_size * 8,
                )
                s.write(f'{unpacked:#x},')
                s.write(separator)
        PwnType._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('],')
        s.write(separator)


class CCharArray(CArray[int]):
    """
    A specific array type targeting char array. Set variable with this type will print
    hexdump of elements.
    """

    _type_ = BaseCType.char

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnType._print_setup(v)
        s.write('<')
        if not v:
            s.write(bytes(self._view).hex(' '))
        elif self._len > 16:
            s.write(opening_separator)
            indent += step
            for i in range(0, self._int_count, 16):
                s.write(' ' * indent)
                b = bytes(self._view[i : i + 16])
                s.write(b.hex(' ').ljust(49))
                s.write('|')
                s.writelines(chr(e) if 0x20 <= e < 0x7F else '.' for e in b)
                s.write('|')
                s.write(separator)
            indent -= step
            s.write(' ' * indent)
        else:
            b = bytes(self._view)
            s.write(b.hex(' '))
            s.write('  |')
            s.writelines(chr(e) if 0x20 <= e < 0x7F else '.' for e in b)
            s.write('|')
        s.write('>,')
        s.write(separator)


class CStruct(PwnType):
    r"""
    Base type of C structure. A structure can be accessed like member, or ``dict``.
    E.g., to access flags in a FILE struct instance one can write ``file._flags`` or
    ``file['_flags']``. To get bytes representation of flags, write ``file[:4]``.
    See examples below.

    Examples:

        Implement a basic C string struct with overlapped field:

        >>> from pwnlib.util.c_primitives import *
        >>> class CString(CStruct):
        ...     _fields_ = [
        ...         ('size', BaseCType.uint),
        ...         ('flag', BaseCType.char, 3, 3),
        ...         ('string', BaseCType.void_p),
        ...     ]
        ...     # recommends adding type hints to enable LSP auto completion
        ...     size: int
        ...     flag: int
        ...     string: int
        ...
        >>> context.clear(arch='amd64')
        >>> cstr = CString()
        >>> cstr.size = 0x12345678
        >>> cstr.flag
        18
        >>> cstr.string = 0x7f9843040440
        >>> cstr
        {
          +0x0 size = 0x12345678,
          +0x3 flag = 0x12,
          +0x8 string = 0x7f9843040440,
        }
        >>> bytes(cstr)
        b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'
        >>> len(cstr)
        16
        >>> print(cstr)
        {0x12345678, 0x12, 0x7f9843040440}
        >>> cstr2 = CString(memoryview(b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'))
        >>> cstr == cstr2
        True
        >>> cstr == b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'
        True
        >>> cstr['flag'] = b'\xab'
        >>> cstr[3:4]
        b'\xab'
        >>> hex(cstr['size'])
        '0xab345678'
        >>> cstr.struntil('string')
        b'xV4\xab\x00\x00\x00\x00'
        >>> cstr.str
        Traceback (most recent call last):
        ...
        AttributeError: 'CString' object has no attribute 'str'
        >>> cstr['str']
        Traceback (most recent call last):
        ...
        AttributeError: 'CString' object has no attribute 'str'
        >>> cstr.offsetof('flag')
        3
        >>> cstr.offsetof('length')
        Traceback (most recent call last):
        ...
        ValueError: 'length' is not exist in 'CString'

        Bitfield is also supported. Bitfield implementation has some known caveats,
        please refer to :py:attr:`pwnlib.util.c_primitives.CStruct._fields_`.

        >>> class StructA(CStruct):
        ...     _fields_ = [
        ...         ('f1', BaseCType.int @ 3),
        ...         ('f2', BaseCType.int @ 5),
        ...         ('f3', BaseCType.int @ 24, 4, 4),
        ...         ('f4', BaseCType.char, 7, 7),
        ...         ('f5', BaseCType.uint @ 20),
        ...         ('f6', BaseCType.byte),
        ...         ('f7', BaseCType.uint @ 10),
        ...     ]
        ...
        >>> class StructB(CStruct):
        ...     _fields_ = [
        ...         ('fa', BaseCType.int @ 25),
        ...         ('fb', BaseCType.ulonglong @ 32),
        ...         ('fc', BaseCType.ulonglong @ 48),
        ...     ]
        ...
        >>> a = StructA()
        >>> a.offsetof('f1') == a.offsetof('f2') == 0
        True
        >>> a.f1 = 3
        >>> a.f2 = 3
        >>> a[4:8] = b'\xab\xcd\xef\x89'
        >>> hex(a.f3)
        '0xefcdab'
        >>> hex(a.f4)
        '0x89'
        >>> a[:4]
        b'\x1b\x00\x00\x00'
        >>> a.offsetof('f5')
        8
        >>> b = StructB()
        >>> len(b)
        16
        >>> b.fa = -1
        >>> b.fb = 0x10101010
        >>> hex(b.fa)
        '0x1ffffff'
        >>> hex(b.fb)
        '0x10101010'
        >>> b.fb = b''
        >>> b[:8]
        b'\x00\x00\x00\x00\x00\x00\x00\x00'
        >>> b.offsetof('fa') == b.offsetof('fb') == 0 and b.offsetof('fc') == 8
        True
        >>> mk_anonymous_cstruct([('x', BaseCType.uchar @ 9)])()
        Traceback (most recent call last):
        ...
        ValueError: Field 'x' takes bitsmore than it can hold (9 bits)
        >>> mk_anonymous_cstruct([('x', (mk_anonymous_carray(BaseCType.int, 1), 1))])()
        Traceback (most recent call last):
        ...
        ValueError: Only BaseCType supports bitfield
        >>> mk_anonymous_cstruct([('x', BaseCType.uchar @ 0)])()
        Traceback (most recent call last):
        ...
        ValueError: bitlen == 0 is unsupported, use explicit offset instead
        >>> bad_value = mk_anonymous_cstruct([('x', BaseCType.uchar @ 3)])()
        >>> bad_value.x = 8
        Traceback (most recent call last):
        ...
        ValueError: value can not fit in bitfield 'x'
    """

    _fields_: list[tuple[str, BitFieldCType] | tuple[str, BitFieldCType, int, int]]
    """
    A ``list`` of struct members. If the struct is not packed, and you would like to
    calculate offsets automatically, then fill out members with 2-element tuples,
    member name and the member type.

    If the struct is packed, you would need to fill out all members with 4-element
    tuples, member name, member type, offset for 64-bit targets and offset for 32-bit
    targets.

    To support bitfield in C, the second element, member type, can be a tuple consisting
    of a :class:`pwnlib.util.c_primitives.BaseCType` and an ``int`` to indicate how
    many bits the member takes. Alternatively, you can use ``@`` on a ``BaseCType`` to
    simplify bitfield representation like ``BaseCType.int @ 24``.

    .. note::
        Bitfield size is inconsistent with compilers, e.g. ``int : 24``, which should
        take only 3 bytes, is calculated as 4 bytes here. To emulate correct layout,
        you may specify the element after bitfield explicitly. And writing bytes to
        bitfield always fills the whole number container, instead of the bits that
        bitfields holds.

    Please refer to :class:`pwnlib.util.c_primitives.CStruct` for examples.
    """
    _components: OrderedDict[str, CompCValue]
    _len: int
    _offsets32_: dict[str, int]
    """
    32-bit cache for member offsets in the struct. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _offsets64_: dict[str, int]
    """
    64-bit cache for member offsets in the struct. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _bitfields32_: dict[str, tuple[int, int]]
    """
    32-bit cache for bitfields information. The key is member name, and value is a
    tuple consisting of ``bit_start`` and ``bitlen``. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _bitfields64_: dict[str, tuple[int, int]]
    """
    64-bit cache for bitfields information. The key is member name, and value is a
    tuple consisting of ``bit_start`` and ``bitlen``. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _int_offsets: dict[str, int]
    _int_bitfields: dict[str, tuple[int, int]]

    def __init__(self, view: BytesLike | memoryview | None = None) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CStruct subclass must define _fields_')
        super().__init__(view)

        self._int_offsets = getattr(self, f'_offsets{context.bits}_')
        self._int_bitfields = getattr(self, f'_bitfields{context.bits}_')
        self._components = OrderedDict()
        for field in self._fields_:
            field_t = field[1]
            off = self._int_offsets[field[0]]
            if isinstance(field_t, tuple):  # bitfield
                field_t = field_t[0]
            if isinstance(field_t, BaseCType):
                self._components[field[0]] = PwnType._calc_size(field_t)
            else:
                size = PwnType._calc_size(field_t)
                assert issubclass(field_t, PwnType)
                if issubclass(field_t, CArray) and size == 0:
                    self._components[field[0]] = field_t(self._view[off:])
                else:
                    self._components[field[0]] = field_t(self._view[off : off + size])

    def _get_int(self, field: str) -> int:
        """
        A specific getter for accessing BaseCType field in CStruct to support bitfield
        and general number.

        Arguments:
            field: The field name in the struct. The field name must be checked that
                   it's a member in the struct.

        Returns:
            The result read from underlying memory view.
        """
        bit_pair = self._int_bitfields.get(field)
        off = self._int_offsets[field]
        size = self._components[field]
        assert isinstance(size, int)
        raw_val = unpack(bytes(self._view[off : off + size]), size * 8)
        if not bit_pair:
            return raw_val
        bitstart, bitlen = bit_pair
        raw_val >>= bitstart
        return raw_val & ((1 << bitlen) - 1)

    def __setattr__(self, name: str, value: Any, /) -> None:
        if '_components' not in self.__dict__ or name not in self._components:
            object.__setattr__(self, name, value)
            return
        rhs = self._components[name]
        if isinstance(rhs, int):
            if isinstance(value, int) and (bit_pair := self._int_bitfields.get(name)):
                bitstart, bitlen = bit_pair
                if value < 0:
                    # need positive value to make following logic work
                    value += 1 << bitlen
                if value.bit_length() > bitlen or value < 0:
                    raise ValueError(f"value can not fit in bitfield '{name}'")
                off = self._int_offsets[name]
                old = unpack(bytes(self._view[off : off + rhs]), rhs * 8)
                mask = ((1 << bitlen) - 1) << bitstart
                value = (value << bitstart) | (old & ~mask)

            if not self._set_int_from(self._int_offsets[name], rhs, value):
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(value)}")
        else:  # isinstance(rhs, PwnType)
            typ = rhs._copy_from(value)
            if typ is not None:
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(typ)}")

    def __getattr__(self, name: str) -> CompCValue:
        if '_components' not in self.__dict__ or name not in self._components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        rhs = self._components[name]
        if isinstance(rhs, int):
            return self._get_int(name)
        return self._components[name]  # PwnType

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: str) -> CompCValue: ...

    def __getitem__(self, key: Any) -> bytes | CompCValue:
        b = self._get_slice(key)
        if b is not None:
            return b
        if isinstance(key, str):
            return getattr(self, key)

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: str, value: BytesLike | CompCValue) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if self._set_slice(key, value):
            return

        if isinstance(key, str):
            setattr(self, key, value)
            return

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    def offsetof(self, field_name: str) -> int:
        """
        Get the offset of some member from struct start.

        Arguments:
            field_name: The name of a member exists in the struct.

        Returns:
            The offset from start.

        Raises:
            ValueError: ``field_name`` is not exist in the struct.
        """
        if field_name not in self._components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        return self._int_offsets[field_name]

    def struntil(self, field_name: str) -> bytes:
        """
        Get sealed buffer until the member.

        Arguments:
            field_name: The name of a member exists in the struct.

        Returns:
            A ``bytes`` slice starts from struct beginning and ends at the member. The
            member is excluded.

        Raises:
            ValueError: ``field_name`` is not exist in the struct.
        """
        if field_name not in self._components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        return bytes(self._view[: self._int_offsets[field_name]])

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnType._print_setup(v)
        # use max offset as width
        w = max(len(hex(off)) for off in self._int_offsets.values()) + 1
        s.write('{')
        s.write(opening_separator)
        indent += step
        for field, value in self._components.items():
            off = self._int_offsets[field]
            s.write(' ' * indent)
            if v:
                s.write(f'{off:<+#{w}x} {field} = ')
            if isinstance(value, PwnType):
                value._print_to_stream(s, v, indent)
            else:  # isinstance(value[0], int)
                unpacked = self._get_int(field)
                s.write(f'{unpacked:#x},')
                s.write(separator)
        PwnType._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('},')
        s.write(separator)


class CUnion(PwnType):
    r"""
    Base type of C union. Like struct, you can access members with dot or like
    ``dict``. E.g., to access ``sival_int`` in a ``sigval`` instance, one can write
    ``val.sival_int`` or ``val['sival_int']``. To get bytes representation of
    ``sival_int``, write ``val[:4]``. See examples below.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> class XU(CUnion):
        ...     _fields_ = [
        ...         ('a', BaseCType.uint),
        ...         ('b', BaseCType.char),
        ...         ('c', BaseCType.longlong),
        ...     ]
        ...
        >>> xu = XU()
        >>> xu.c = 0x123456789abcdef0
        >>> xu['b']
        240
        >>> xu.b = 0
        >>> xu.a
        2596068864
        >>> xu
        {
          a = 0x9abcde00,
          b = 0x0,
          c = 0x123456789abcde00,
        }
        >>> print(xu)
        {0x9abcde00, 0x0, 0x123456789abcde00}
        >>> bytes(xu)
        b'\x00\xde\xbc\x9axV4\x12'
        >>> xu[:]
        b'\x00\xde\xbc\x9axV4\x12'
        >>> len(xu)
        8
        >>> len(mk_anonymous_cunion([('a', mk_anonymous_cchararray(5)), ('b', BaseCType.int)])())
        8
        >>> xu[:1] = b'123'
        Traceback (most recent call last):
        ...
        ValueError: Filling bytes larger than sliced memory
        >>> xu[0] = b'123'
        Traceback (most recent call last):
        ...
        ValueError: Can not access struct with 'int' subscript
        >>> xu[-99:] = b'123'
        Traceback (most recent call last):
        ...
        IndexError: Illegal index on memoryview
        >>> xu.b = 9999
        Traceback (most recent call last):
        ...
        ValueError: pack(): number does not fit within word_size [0, 9999, 256]
    """

    _fields_: list[tuple[str, CType]]
    """
    A ``list`` of types in the union. The type is described in a ``tuple``, the first
    element is member name, and the secone one is member type.
    """
    _components: OrderedDict[str, CompCValue]

    def __init__(self, view: BytesLike | memoryview | None = None) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CUnion subclass must define _fields_')
        super().__init__(view)

        self._components = OrderedDict()
        for field in self._fields_:
            field_t = field[1]
            if isinstance(field_t, BaseCType):
                self._components[field[0]] = PwnType._calc_size(field_t)
            else:
                size = PwnType._calc_size(field_t)
                assert issubclass(field_t, PwnType)
                if issubclass(field_t, CArray) and size == 0:
                    size = self._len
                self._components[field[0]] = field_t(self._view[:size])

    def __getattr__(self, name: str) -> CompCValue:
        if '_components' not in self.__dict__ or name not in self._components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        rhs = self._components[name]
        if isinstance(rhs, int):
            return unpack(bytes(self._view[:rhs]), rhs * 8)
        return self._components[name]  # PwnType

    def __setattr__(self, name: str, value: Any, /) -> None:
        if '_components' not in self.__dict__ or name not in self._components:
            object.__setattr__(self, name, value)
            return
        rhs = self._components[name]
        if isinstance(rhs, int):
            if not self._set_int_from(0, rhs, value):
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(value)}")
        else:  # isinstance(rhs, PwnType)
            typ = rhs._copy_from(value)
            if typ is not None:
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(typ)}")

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: str) -> CompCValue: ...

    def __getitem__(self, key: Any) -> bytes | CompCValue:
        b = self._get_slice(key)
        if b is not None:
            return b

        if isinstance(key, str):
            return getattr(self, key)

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: str, value: BytesLike | CompCValue) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if self._set_slice(key, value):
            return

        if isinstance(key, str):
            setattr(self, key, value)
            return

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnType._print_setup(v)
        s.write('{')
        s.write(opening_separator)
        indent += step
        for field, value in self._components.items():
            s.write(' ' * indent)
            if v:
                s.write(f'{field} = ')
            if isinstance(value, PwnType):
                value._print_to_stream(s, v, indent)
            else:  # isinstance(value, int)
                unpacked = unpack(bytes(self._view[:value]), value * 8)
                s.write(f'{unpacked:#x},')
                s.write(separator)
        PwnType._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('},')
        s.write(separator)


class CEnum(PwnType):
    r"""
    Base type of a C enum. This can be used to beautify struct output.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> from enum import IntEnum
        >>> class XEnum(IntEnum):
        ...     X1 = 1
        ...     X2 = 2
        ...
        >>> class X(CEnum):
        ...     _size_type_ = BaseCType.int
        ...     _disp_type_ = XEnum
        ...
        >>> Xarr = mk_anonymous_carray(X, 1)
        >>> e = Xarr()
        >>> e[0] = 1
        >>> e[0]
        0x1 <XEnum.X1: 1>
        >>> print(e[0])
        0x1 <XEnum.X1>
        >>> e[0] = 233
        >>> e[0]
        0xe9
        >>> int(e[0])
        233
        >>> e[0][:1] = b'\x02'
        >>> e[0] == 2 and e[0] == X(b'\x02\x00\x00\x00')
        True
    """

    _size_type_: CType
    """
    Defines how many bytes this enum takes.
    """
    _disp_type_: type[IntEnum] | type[IntFlag]
    """
    The internal ``IntEnum`` type for display. When accessing the ``CEnum``, a new
    ``IntEnum`` will be initialized to resolve the value on the memory.
    """

    def __init__(self, view: BytesLike | memoryview | None = None) -> None:
        if not hasattr(self, '_size_type_') or not hasattr(self, '_disp_type_'):
            msg = 'CEnum subclass must define _size_type_ and _disp_type_'
            raise NotImplementedError(msg)
        super().__init__(view)

    def __getitem__(self, key: slice) -> bytes:
        b = self._get_slice(key)
        if b is not None:
            return b
        raise ValueError(f"'{_type(key)}' is not supported to access '{_type(self)}'")

    def __setitem__(self, key: slice, value: BytesLike) -> None:
        if self._set_slice(key, value):
            return
        raise ValueError(f"'{_type(key)}' is not supported to access '{_type(self)}'")

    def _copy_from(self, value: Any) -> type[Any] | None:
        typ = super()._copy_from(value)
        if typ is None:
            return typ
        if isinstance(value, int):
            self._view[:] = pack(value, self._len * 8)
            return None
        return typ

    def __int__(self) -> int:
        return unpack(bytes(self._view), self._len * 8)

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, int):
            return int(self) == value
        return super().__eq__(value)

    def _print_to_stream(self, s: TextIOBase, v: bool, _: int) -> None:
        _, separator, _ = PwnType._print_setup(v)
        val = int(self)
        try:
            member = self._disp_type_(val)
        except ValueError:
            s.write(hex(val))
        else:
            if v:
                s.write(f'{val:#x} {Enum.__repr__(member)}')
            else:
                s.write(f'{val:#x} <{Enum.__str__(member)}>')
        s.write(',')
        s.write(separator)


class CFlag(CEnum):
    """
    Base type of a C flag. This can be used to beautify struct output.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> from enum import IntFlag
        >>> class XFlag(IntFlag):
        ...     X1 = 1
        ...     X2 = 2
        ...
        >>> class X(CFlag):
        ...     _size_type_ = BaseCType.int
        ...     _disp_type_ = XFlag
        ...
        >>> Xarr = mk_anonymous_carray(X, 1)
        >>> f = Xarr()
        >>> f[0] = 1
        >>> f[0]
        0x1 <XFlag.X1: 1>
        >>> f[0] = XFlag.X2
        >>> print(f[0])
        0x2 <XFlag.X2>
        >>> int(f[0])
        2
        >>> f[0] == 2
        True
        >>> f[0][:1].hex()
        '02'
    """

    _size_type_: CType
    """
    Defines how many bytes this flag takes.
    """
    _disp_type_: type[IntFlag]
    """
    The internal ``IntFlag`` type for display. When accessing the ``CFlag``, a new
    ``IntFlag`` will be initialized to resolve the value on the memory.
    """

    def _print_to_stream(self, s: TextIOBase, v: bool, _: int) -> None:
        _, separator, _ = PwnType._print_setup(v)
        val = int(self)
        try:
            member = self._disp_type_(val)
        except ValueError:
            s.write(hex(val))
        else:
            if v:
                s.write(f'{val:#x} {Flag.__repr__(self._disp_type_(val))}')
            else:
                s.write(f'{val:#x} <{Flag.__str__(self._disp_type_(val))}>')
        s.write(',')
        s.write(separator)

def mk_anonymous_carray(
    elem_type: CType,
    count: int,
    align: int = 0,
) -> type[CArray[CompCValue]]:
    """
    Factory function to generate an anonymous ``CArray``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_carray(BaseCType.int, 2)()
        [
          [0] = 0x0,
          [1] = 0x0,
        ]
    """
    fields: dict[str, Any] = {'_type_': elem_type, '_count_': count}
    if align:
        fields['_align_'] = align
    return type(f'AnonymousCArray[{_type(elem_type)}]', (CArray,), fields)


def mk_anonymous_cchararray(count: int) -> type[CCharArray]:
    """
    Factory function to generate an anonymous ``CCharArray``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cchararray(5)(memoryview(b'hello'))
        <68 65 6c 6c 6f  |hello|>
    """
    fields: dict[str, Any] = {'_type_': BaseCType.char, '_count_': count}
    return type('AnonymousCCharArray', (CCharArray,), fields)


def mk_anonymous_cstruct(
    fields: list[tuple[str, CType] | tuple[str, CType, int, int]],
) -> type[CStruct]:
    """
    Factory function to generate an anonymous ``CStruct``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cstruct([('aaa', BaseCType.int)])()
        {
          +0x0 aaa = 0x0,
        }
    """
    return type('AnonymousCStruct', (CStruct,), {'_fields_': fields})


def mk_anonymous_cunion(fields: list[tuple[str, CType]]) -> type[CUnion]:
    """
    Factory function to generate an anonymous ``CUnion``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cunion([('x', BaseCType.int), ('y', BaseCType.char)])()
        {
          x = 0x0,
          y = 0x0,
        }
    """
    return type('AnonymousCUnion', (CUnion,), {'_fields_': fields})
