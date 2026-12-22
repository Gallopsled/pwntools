r"""
C union implementation. Please refer to
:class:`~pwnlib.util.c_primitives.c_union.CUnion` for actual documentation. Some edge
cases are covered by following doctests.

Coverage tests:
    Tests for _calc_layout:

    >>> from pwnlib.util.c_primitives import *
    >>> from pwnlib.context import context
    >>> context.clear(arch='amd64')
    >>> U = mk_anonymous_cunion([('a', mk_anonymous_cchararray(5)), ('b', ScalarType.int)])
    >>> len(U())
    8
    >>> mk_anonymous_cstruct([('tag', ScalarType.char), ('u', U)])().offsetof('u')
    4
    >>> Wide = mk_anonymous_cunion([('a', ScalarType.char), ('b', ScalarType.int)], align=8)
    >>> mk_anonymous_cstruct([('tag', ScalarType.char), ('u', Wide)])().offsetof('u')
    8
    >>> context.clear()

    Tests for __init__, __getattr__ and __setattr__:

    >>> mk_anonymous_cunion([])()
    Traceback (most recent call last):
    ...
    ValueError: No field in union or all fields are anonymous
    >>> mk_anonymous_cunion([('', ScalarType.int)])()
    Traceback (most recent call last):
    ...
    ValueError: No field in union or all fields are anonymous
    >>> class Broken(CUnion):
    ...     pass
    ...
    >>> Broken()
    Traceback (most recent call last):
    ...
    NotImplementedError: CUnion subclass must define _fields_
    >>> v = mk_anonymous_cunion([('a', ScalarType.int)])()
    >>> v.b
    Traceback (most recent call last):
    ...
    AttributeError: 'AnonymousCUnion' object has no attribute 'b'
    >>> v.b = 1
    Traceback (most recent call last):
    ...
    AttributeError: 'AnonymousCUnion' object has no attribute 'b'
    >>> v.a = 1.0
    Traceback (most recent call last):
    ...
    ValueError: Can't set AnonymousCUnion.a with float
"""

from collections.abc import Iterator
from dataclasses import field
from io import TextIOBase
from typing import Any, overload

from pwnlib.util.c_primitives.c_array import CArray
from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_composite import CompositeType
from pwnlib.util.c_primitives.c_scalar import ScalarType
from pwnlib.util.c_primitives.helpers import (
    BytesLike,
    Layout,
    OSFingerprint,
    PwnType,
    _align_up,
    _type,
)


class CUnion(CompositeType):
    r"""
    Base type of C union. User may access union with member's name, like a ``dict``.
    Of course slice is also acceptable to get ``bytes`` in that region of memory.
    Empty union is not implemented, just replace it with a ``char``. Bitfields are
    also not implemented as barely nobody use it. If you do have such demand, you
    can emulate it with anonymous struct.

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Examples:
        ``sigval`` from ``signal.h``: an ``int`` and a pointer sharing the
        same storage.

        >>> from pwnlib.util.c_primitives import *
        >>> class anon(CStruct):
        ...     _fields_ = [
        ...         ('err1', mk_anonymous_cchararray(6)),
        ...         ('err2', mk_anonymous_cchararray(7)),
        ...         ('err3', mk_anonymous_cchararray(6)),
        ...         ('err4', mk_anonymous_cchararray(6)),
        ...     ]
        ...
        >>> class ErrorNames(CUnion):
        ...     _fields_ = [
        ...         ('errs', mk_anonymous_cchararray(0)),
        ...         ('strpile', anon),
        ...     ]
        ...     # recommends adding type hints to enable LSP auto completion
        ...     errs: CCharArray
        ...     strpile: anon
        ...
        >>> names = ErrorNames()
        >>> names.strpile.err1 = b'EPERM\0'
        >>> names.strpile.err2 = b'ENOENT\0'
        >>> names.strpile.err3 = b'ESRCH\0'
        >>> names['strpile'].err4 = b'EINTR\0'
        >>> names.errs
        <
          45 50 45 52 4d 00 45 4e 4f 45 4e 54 00 45 53 52  |EPERM.ENOENT.ESR|
          43 48 00 45 49 4e 54 52 00                       |CH.EINTR.|
        >
        >>> class VarUnion(CUnion):
        ...     _fields_ = [
        ...         ('ints', mk_anonymous_carray(ScalarType.int, 0)),
        ...         ('bytes', mk_anonymous_cchararray(0)),
        ...     ]
        ...
        >>> union = VarUnion(memoryview(bytearray(16)))
        >>> union['bytes'] = bytes.fromhex('01000000020000000300000004000000')
        >>> union[3:4] = b'\x1a'
        >>> union
        {
          ints = [
            [0] = 0x1a000001,
            [1] = 0x2,
            [2] = 0x3,
            [3] = 0x4,
          ],
          bytes = <01 00 00 1a 02 00 00 00 03 00 00 00 04 00 00 00  |................|>,
        }
        >>> union[:4]
        b'\x01\x00\x00\x1a'

        :class:`~pwnlib.util.c_primitives.c_union.CUnion` is iterable like a ``dict``:

        >>> union = mk_anonymous_cunion([
        ...     ('a', ScalarType.int),
        ...     ('b', ScalarType.uint),
        ...     ('c', ScalarType.char),
        ... ])()
        >>> union.a = 5
        >>> list(union)
        ['a', 'b', 'c']
        >>> list(reversed(union))
        ['c', 'b', 'a']
        >>> 'a' in union
        True
    """

    _fields_: list[tuple[str, PwnType]]
    """
    A ``list`` of types in the union. The type is described in a ``tuple``, the first
    element is member name, and the secone one is member type.

    .. note::
        Bitfield is not supported for :class:`~pwnlib.util.c_primitives.c_union.CUnion`
        yet, if you do have this kind of niche demand, please file an issue.

    .. important::
        Child class must fill this field.
    """
    _pv_variable: bool
    """
    For :class:`~pwnlib.util.c_primitives.c_union.CUnion`, **variable** means every
    member in the union is variable. For variable union, the actual length is
    determined by the size of ``view``. If the internal field is variable, the field
    can access the ``view`` of :class:`~pwnlib.util.c_primitives.c_union.CUnion`. This
    variable is injected when running
    :meth:`~pwnlib.util.c_primitives.c_union.CUnion._calc_layout` first time.
    """
    _pv_components: dict[str, PwnValue]  # dict is ordered by insertion from py3.7
    _pv_initialized: bool

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CUnion subclass must define _fields_')
        self.__dict__['_pv_initialized'] = False
        super().__init__(view, ctx)

        self._pv_components = {}
        for field in self._fields_:
            name = field[0]
            field_type = field[1]
            layout = field_type._get_layout(self._pv_ctx)
            size = layout.size
            if '_pv_variable' in field_type.__dict__ and field_type._pv_variable:
                size = self._pv_len
            self._pv_components[name] = field_type(self._pv_view[:size], self._pv_ctx)
        self.__dict__['_pv_initialized'] = True

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # CUnion does not support bitfields as they are somewhat meaningless
        if len(cls._fields_) == 0 or all(not field[0] for field in cls._fields_):
            raise ValueError('No field in union or all fields are anonymous')
        elem_layouts = [field[1]._get_layout(ctx) for field in cls._fields_]
        if '_pv_variable' not in cls.__dict__:
            # _pv_variable is non-inheritable; see PwnValue._pv_variable.
            cls._pv_variable = all(
                '_pv_variable' in field[1].__dict__ and field[1]._pv_variable
                for field in cls._fields_
            )
        if '_align_' in cls.__dict__:
            align = cls._align_
        else:
            align = max(layout.align for layout in elem_layouts)
        size = max(layout.size for layout in elem_layouts)
        return Layout(_align_up(size, align), align)

    def __getattr__(self, name: str) -> Any:
        """
        Read a member of the union. The value is whatever the member type resolves to
        on memory, i.e. an ``int``/``float`` for scalars and the composite object
        itself for composite types.
        """
        if '_pv_components' not in self.__dict__ or name not in self._pv_components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        return self._pv_components[name]._get_self()

    def __setattr__(self, name: str, value: Any, /) -> None:
        if not self._pv_initialized or name in self.__dict__:
            return object.__setattr__(self, name, value)
        if name not in self._pv_components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        rhs = self._pv_components[name]
        typ = rhs._copy_from(value)
        if typ is not None:
            raise ValueError(f"Can't set {_type(self)}.{name} with {_type(typ)}")

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: str) -> Any: ...

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            return getattr(self, key)
        return super().__getitem__(key)

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: str, value: Any) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if isinstance(key, str):
            setattr(self, key, value)
            return None
        return super().__setitem__(key, value)

    def __iter__(self) -> Iterator[str]:
        return iter(self._pv_components)

    def __reversed__(self) -> Iterator[str]:
        return reversed(self._pv_components)

    def __contains__(self, item: str) -> bool:
        return item in self._pv_components

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnValue._print_setup[v]
        s.write('{')
        s.write(opening_separator)
        indent += step
        for field, value in self._pv_components.items():
            s.write(' ' * indent)
            if v:
                s.write(f'{field} = ')
            value._print_to_stream(s, v, indent)
            s.write(',')
            s.write(separator)
        PwnValue._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('}')


def mk_anonymous_cunion(
    fields: list[tuple[str, PwnType]],
    align: int = 0,
) -> type[CUnion]:
    """
    Factory function to generate an anonymous ``CUnion``.

    Arguments:
        fields: The field definitions contained by the union.
        align: An optional specified alignment for the union.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cunion([('x', ScalarType.int), ('y', ScalarType.char)])()
        {
          x = 0x0,
          y = 0x0 '\\x00',
        }
    """
    members: dict[str, Any] = {'_fields_': fields}
    if align:
        members['_align_'] = align
    return type('AnonymousCUnion', (CUnion,), members)
