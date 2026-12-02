from collections.abc import Iterator
from io import TextIOBase
from typing import Any, Generic, overload

from pwnlib.util.c_primitives.c_base import (
    ArrayItemT,
    BaseCType,
    BytesLike,
    CompCValue,
    CType,
    PwnType,
    _type,
)
from pwnlib.util.packing import unpack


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
