r"""
C array implementation. Please refer to
:class:`~pwnlib.util.c_primitives.c_array.CArray` for actual documentation. Some edge
cases are covered by following doctests.

Coverage tests:
    >>> from pwnlib.util.c_primitives import *

    Tests for __setitem__:

    >>> char4 = mk_anonymous_cchararray(4)
    >>> string4 = mk_anonymous_carray(char4, 4)
    >>> pile4 = mk_anonymous_carray(string4, 4)
    >>> pile4()[0] = char4()
    Traceback (most recent call last):
    ...
    ValueError: Can't set char[][] with char[]

    Tests for _calc_layout:

    >>> Wide = mk_anonymous_carray(ScalarType.short, 2, align=8)
    >>> len(Wide())
    4
    >>> mk_anonymous_cstruct([('tag', ScalarType.char), ('pairs', Wide)])().offsetof('pairs')
    8

    Tests for __init__:

    >>> CArray()
    Traceback (most recent call last):
    ...
    NotImplementedError: CArray subclass must define _type_ and _count_
    >>> var_type = mk_anonymous_cchararray(0)
    >>> mk_anonymous_carray(var_type, 0)(b'aaaaaa')
    Traceback (most recent call last):
    ...
    TypeError: Variable char[][] can't hold variable char[]
    >>> var_struct = mk_anonymous_cstruct([
    ...     ('a', ScalarType.int),
    ...     ('b', ScalarType.char * 0),
    ... ])
    >>> var_arr = (var_struct * 1)()
    >>> print((ScalarType.int * 0)(memoryview(b'')))
    []
"""

from collections.abc import Iterator
from io import TextIOBase
from typing import Any, Generic, Protocol, TypeVar, overload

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

T = TypeVar('T', covariant=True)


class PwnArray(Protocol[T]):
    """
    Use me when writing type hints, instead of :class:`CArray`! :class:`CArray`
    requires its element type to be a subclass of
    :class:`~pwnlib.util.c_primitives.c_base.PwnValue`, but indexing returns
    an ``int``, a ``float`` or a composite object, depending on the element type.

    Don't forget to update this protocol class if you updated :class:`CArray`.
    """

    @overload
    def __getitem__(self, key: int) -> T: ...
    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __setitem__(self, key: int, value: Any) -> None: ...
    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    def __iter__(self) -> Iterator[T]: ...
    def __reversed__(self) -> Iterator[T]: ...
    def __contains__(self, item: Any) -> bool: ...
    def __len__(self) -> int: ...
    def __bytes__(self) -> bytes: ...
    def __eq__(self, value: object, /) -> bool: ...
    def __flat__(self) -> bytes: ...

    @classmethod
    def _get_layout(cls, ctx: OSFingerprint) -> Layout: ...

    _pv_variable: bool
    _pv_buf: bytearray | None
    _pv_view: memoryview
    _pv_len: int
    _pv_ctx: OSFingerprint
    _pv_components: list[PwnValue]


#: The element type of a C array.
CArrayItemT = TypeVar('CArrayItemT', bound=PwnValue)


class CArray(CompositeType, Generic[CArrayItemT]):
    r"""
    A generic array to implement statments like ``int arr[3];`` in C. An array can be
    accessed with ``int`` subscript. ``slice`` is used to access underlying memory view
    object. E.g., for the definition above, write ``arr[1]`` to access second element,
    or write ``arr[4:8]`` to get bytes representation of second element.

    .. important::
        The conventions of accessing :class:`~pwnlib.util.c_primitives.c_base.PwnValue`
        are, the length of an instance is always how many bytes it takes and when
        accessing an instance with ``slice``, the ``slice`` is always considered as
        byte subscript, instead of member subscript. Take ``int arr[3];`` as an
        example, ``arr[1:3]`` gives you ``bytes`` content from byte 1 to byte 3, not
        ``[arr[1], arr[2]]``.

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    .. tip::
        If you don't want to create a named array type, you can invoke
        :func:`~pwnlib.util.c_primitives.c_array.mk_anonymous_carray` or
        :func:`~pwnlib.util.c_primitives.c_array.mk_anonymous_cchararray` to create
        anonymous types. Or use our syntactic sugar, do as what :mod:`~ctypes` does,
        simply write ``type * count``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> class Int4(CArray):
        ...     _type_ = ScalarType.uint
        ...     _count_ = 4
        ...
        >>> arr = Int4(memoryview(bytearray(16)))
        >>> arr[-4] = 0x13371337
        >>> arr[1] = 0xdeadbeef
        >>> arr[0], arr[1]
        (322376503, 3735928559)
        >>> arr[4:8]
        b'\xef\xbe\xad\xde'
        >>> arr[1:2]
        b'\x13'
        >>> arr[9:10] = b'\x40'
        >>> arr
        [
          [0] = 0x13371337,
          [1] = 0xdeadbeef,
          [2] = 0x4000,
          [3] = 0x0,
        ]
        >>> print(arr)
        [0x13371337, 0xdeadbeef, 0x4000, 0x0]
        >>> len(arr)
        16

        :class:`~pwnlib.util.c_primitives.c_array.CArray` is iterable:

        >>> list(arr)
        [322376503, 3735928559, 16384, 0]
        >>> list(reversed(arr))
        [0, 16384, 3735928559, 322376503]
        >>> 322376503 in arr
        True

        Use anonymous types or ``*`` if you don't want to name the array:

        >>> int3 = mk_anonymous_carray(ScalarType.int, 3)
        >>> print(int3(b'\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00'))
        [0x1, 0x2, 0x3]
        >>> char3 = ScalarType.byte * 3
        >>> print(char3(b'ABC'))
        <41 42 43>
    """

    _type_: type[CArrayItemT]
    """
    The type of elements in array.

    .. important::
        Child class must fill this field.
    """
    _count_: int
    """
    The count of elements in array. This value can be ``0`` to indicate this array is
    variable, but in this case ``view`` must be not be ``None`` because the actual
    length is undetermined. If :attr:`~pwnlib.util.c_primitives.c_array.CArray._count_`
    is ``0``, internal count will be calculated so user still have bound restrictions
    when accessing elements.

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
    For :class:`~pwnlib.util.c_primitives.c_array.CArray`, **variable** means the
    element count in array is ``0``. E.g., ``int arr[0];``. For variable array, the
    actual length is determined by the size of ``view``. If the internal type is
    variable, then the element can access the view of
    :class:`~pwnlib.util.c_primitives.c_array.CArray` starting from its offset. This
    variable is injected when running
    :meth:`~pwnlib.util.c_primitives.c_array.CArray._calc_layout` first time.
    """
    _pv_components: list[CArrayItemT]

    @classmethod
    def _get_count(cls, _ctx: OSFingerprint) -> int:
        """
        Some array length may differ from context, for example,
        ``char [5 * sizeof(long)]``, so subclass may utilize this function to
        dynamically generate this value. By default it returns ``_count_``.
        """
        return cls._count_

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        super().__init__(view, ctx)

        layout = type(self)._type_._get_layout(self._pv_ctx)
        self._int_size = layout.size
        step = _align_up(layout.size, layout.align)
        if self._pv_variable:
            if step == 0:
                self_name = _type(self)
                elem_name = _type(type(self)._type_)
                raise TypeError(f"Variable {self_name} can't hold variable {elem_name}")
            self._int_count = self._pv_len // step
        else:
            self._int_count = type(self)._get_count(self._pv_ctx)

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
        if not hasattr(cls, '_type_') or not hasattr(cls, '_count_'):
            raise NotImplementedError('CArray subclass must define _type_ and _count_')
        if '_pv_variable' not in cls.__dict__:
            # _pv_variable is non-inheritable; see PwnValue._pv_variable.
            cls._pv_variable = cls._get_count(ctx) == 0
        elem_layout = cls._type_._get_layout(ctx)
        align = cls._align_ if '_align_' in cls.__dict__ else elem_layout.align
        size = cls._get_count(ctx) * _align_up(elem_layout.size, elem_layout.align)
        return Layout(size, align)

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: int) -> CArrayItemT: ...

    def __getitem__(self, key: Any) -> bytes | CArrayItemT:
        if isinstance(key, int):
            return self._pv_components[key]._get_self()
        return super().__getitem__(key)

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: int, value: Any) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if isinstance(key, int):
            typ = self._pv_components[key]._copy_from(value)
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
        return item in self._pv_components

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

    Examples:
        >>> alphatable = mk_anonymous_cchararray(26)(b'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        >>> alphatable
        <
          41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|
          51 52 53 54 55 56 57 58 59 5a                    |QRSTUVWXYZ|
        >
        >>> print(alphatable)
        <41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50 51 52 53 54 55 56 57 58 59 5a>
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
    return type(f'{_type(elem_type)}[]', (CArray,), fields)


def mk_anonymous_cchararray(count: int, align: int = 0) -> type[CCharArray]:
    """
    Factory function to generate an anonymous ``CCharArray``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cchararray(5)(memoryview(b'hello world'))
        <68 65 6c 6c 6f  |hello|>
    """
    fields: dict[str, Any] = {'_type_': ScalarType.char, '_count_': count}
    if align:
        fields['_align_'] = align
    return type('char[]', (CCharArray,), fields)
