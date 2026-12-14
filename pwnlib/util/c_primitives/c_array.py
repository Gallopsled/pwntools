from collections.abc import Iterator
from io import TextIOBase
from typing import Any, Generic, TypeVar, overload

from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_composite import CompositeType
from pwnlib.util.c_primitives.c_scalar import CChar, CFloat, CInt, ScalarType
from pwnlib.util.c_primitives.helpers import (
    BytesLike,
    Layout,
    OSFingerprint,
    _align_up,
    _type,
)
from pwnlib.util.packing import unpack

CArrayItemT = TypeVar('CArrayItemT', bound='PwnValue')


class CArray(CompositeType, Generic[CArrayItemT]):
    r"""
    A generic array to implement statments like ``int arr[3];`` in C. An array can be
    accessed with ``int`` subscript. ``slice`` is used to access underlying memory view
    object. E.g., for the definition above, write ``arr[1]`` to access second element,
    or write ``arr[4:8]`` to get bytes representation of second element.

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Examples:
        A named array with 4 ints:

        >>> from pwnlib.util.c_primitives import *
        >>> from pwnlib.context import context
        >>> context.clear(arch='i386')
        >>> class Int4(CArray):
        ...     _type_ = ScalarType.int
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

        >>> anon_struct = mk_anonymous_cstruct([('k', ScalarType.char), ('v', ScalarType.ushort)])
        >>> anon_cls = mk_anonymous_carray(anon_struct, 2, 8)
        >>> # anon_cls._align_ == 8, it's not the internal alignment for
        >>> # elements, but the external alignment for composite types which
        >>> # contain it.
        >>> anon = anon_cls()
        >>> len(anon)
        8
        >>> anon[0] = None
        Traceback (most recent call last):
        ...
        ValueError: Can't set AnonymousCStruct with NoneType
        >>> anon[0] = b'KVPR'
        >>> print(next(iter(anon)))
        {'K', 0x5250}
        >>> class DictLen(CStruct):
        ...     _fields_ = [
        ...         ('dict', anon_cls),
        ...         ('capacity', ScalarType.int),
        ...     ]
        ...
        >>> DictLen().offsetof('capacity')
        8
        >>> len(DictLen())
        16
        >>> # dict: 8B + 8B padding; capacity: 4B + 12B padding

        Array length can be 0, but the only way to use it is via ``CStruct``.

        >>> from pwnlib.util.packing import p64
        >>> class Chunk(CStruct):
        ...     _fields_ = [
        ...         ('prev_size', ScalarType.ulong),
        ...         ('size', ScalarType.long),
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

        >>> vararr = mk_anonymous_carray(ScalarType.int, 0)
        >>> vararr()
        Traceback (most recent call last):
        ...
        BufferError: The len of AnonymousCArray[int] is 0, view must not be empty
        >>> vararr(memoryview(b''))
        Traceback (most recent call last):
        ...
        BufferError: The len of AnonymousCArray[int] is 0, view must not be empty
    """

    _type_: type[CArrayItemT]
    """
    The type of elements in array.

    .. important::
        Child class must fill this field.
    """
    _count_: int
    """
    The count of elements in array. This value can be ``0`` if and only if the array is
    constructed with a ``memoryview``, and the length of that memoryview is not 0.
    An internal count will be calculated in that case so user still have bound
    restrictions when accessing elements.

    .. important::
        Child class must fill this field.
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
    _pv_variable: bool
    """
    For :py:class:`CArray`, **variable** means the element count in array is
    ``0``. E.g., ``int arr[0];``. For variable array, the actual length is
    determined by the size of ``view``. If the internal type is variable,
    then the element can access the view of :py:class:`CArray` starting from
    its offset. This variable is injected when running
    :py:meth:`CArray._calc_layout` first time.
    """
    _pv_components: list[CArrayItemT]

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_type_') or not hasattr(self, '_count_'):
            raise NotImplementedError('CArray subclass must define _type_ and _count_')
        super().__init__(view, ctx)

        layout = type(self)._type_._get_layout(self._pv_ctx)
        self._int_size = layout.size
        step = _align_up(layout.size, layout.align)
        if self._pv_variable:
            self._int_count = self._pv_len // step
        else:
            self._int_count = self._count_

        step = max(layout.align, layout.size)
        if '_pv_variable' in self._type_.__dict__ and self._type_._pv_variable:
            self._pv_components = [
                self._type_(self._pv_view[i * step :], self._pv_ctx)
                for i in range(self._int_count)
            ]
        else:
            sz = self._int_size
            self._pv_components = [
                self._type_(self._pv_view[i * step : i * step + sz], self._pv_ctx)
                for i in range(self._int_count)
            ]

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        if '_pv_variable' not in cls.__dict__:
            # _pv_variable is non-inheritable; see PwnValue._pv_variable.
            cls._pv_variable = cls._count_ == 0
        elem_layout = cls._type_._get_layout(ctx)
        align = cls._align_ if '_align_' in cls.__dict__ else elem_layout.align
        size = cls._count_ * _align_up(elem_layout.size, elem_layout.align)
        return Layout(size, align)

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: int) -> CArrayItemT: ...

    def __getitem__(self, key: Any) -> bytes | CArrayItemT:
        if isinstance(key, int):
            idx = key
            if idx < 0:
                idx += self._int_count
            if idx >= self._int_count or idx < 0:
                raise IndexError(f'Illegal index on elements')
            return self._pv_components[idx]._get_self()
        return super().__getitem__(key)

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: int, value: Any) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if isinstance(key, int):
            idx = key
            if idx < 0:
                idx += self._int_count
            if idx >= self._int_count or idx < 0:
                raise IndexError(f'Illegal index on elements')
            typ = self._pv_components[idx]._copy_from(value)
            if typ is not None:
                expected = self._type_
                raise ValueError(f"Can't set {_type(expected)} with {_type(typ)}")
            return None
        return super().__setitem__(key, value)

    def __iter__(self) -> Iterator[CArrayItemT]:
        return (e._get_self() for e in self._pv_components)

    def __reversed__(self) -> Iterator[CArrayItemT]:
        return (e._get_self() for e in reversed(self._pv_components))

    def __contains__(self, item: Any) -> bool:
        return any(item == e for e in self._pv_components)

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnValue._print_setup[v]
        s.write('[')
        if self._int_count == 0:
            s.write(']')
            return
        s.write(opening_separator)
        indent += step
        w = len(str(self._int_count))
        for i in range(self._int_count):
            s.write(' ' * indent)
            if v:
                s.write(f'[{i:<{w}}] = ')
            self._pv_components[i]._print_to_stream(s, v, indent)
            s.write(',')
            s.write(separator)
        PwnValue._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write(']')


class CCharArray(CArray[CChar]):
    """
    A specific array type targeting char array. Set variable with this type will print
    hexdump of elements.
    """

    _type_ = ScalarType.char

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnValue._print_setup[v]
        s.write('<')
        if not v:
            s.write(bytes(self._pv_view).hex(' '))
        elif self._pv_len > 16:
            s.write(opening_separator)
            indent += step
            for i in range(0, self._int_count, 16):
                s.write(' ' * indent)
                b = bytes(self._pv_view[i : i + 16])
                s.write(b.hex(' ').ljust(49))
                s.write('|')
                s.writelines(chr(e) if 0x20 <= e < 0x7F else '.' for e in b)
                s.write('|')
                s.write(separator)
            indent -= step
            s.write(' ' * indent)
        else:
            b = bytes(self._pv_view)
            s.write(b.hex(' '))
            s.write('  |')
            s.writelines(chr(e) if 0x20 <= e < 0x7F else '.' for e in b)
            s.write('|')
        s.write('>')


def mk_anonymous_carray(
    elem_type: type[CArrayItemT],
    count: int,
    align: int = 0,
) -> type[CArray[CArrayItemT]]:
    """
    Factory function to generate an anonymous ``CArray``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_carray(ScalarType.int, 2)()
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
        >>> mk_anonymous_cchararray(5)(memoryview(b'hello world'))
        <68 65 6c 6c 6f  |hello|>
    """
    fields: dict[str, Any] = {'_type_': ScalarType.char, '_count_': count}
    return type('AnonymousCCharArray', (CCharArray,), fields)
