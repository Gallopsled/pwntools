from collections import OrderedDict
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
    Base type of C union. Like struct, you can access members with dot or like
    ``dict``. E.g., to access ``sival_int`` in a ``sigval`` instance, one can write
    ``val.sival_int`` or ``val['sival_int']``. To get bytes representation of
    ``sival_int``, write ``val[:4]``. See examples below.

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> class XU(CUnion):
        ...     _fields_ = [
        ...         ('a', ScalarType.uint),
        ...         ('b', ScalarType.char),
        ...         ('c', ScalarType.longlong),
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
          b = 0x0 '\x00',
          c = 0x123456789abcde00,
        }
        >>> print(xu)
        {0x9abcde00, '\x00', 0x123456789abcde00}
        >>> bytes(xu)
        b'\x00\xde\xbc\x9axV4\x12'
        >>> xu[:]
        b'\x00\xde\xbc\x9axV4\x12'
        >>> len(xu)
        8
        >>> len(mk_anonymous_cunion([('a', mk_anonymous_cchararray(5)), ('b', ScalarType.int)])())
        8
        >>> xu[:1] = b'123'
        Traceback (most recent call last):
        ...
        ValueError: Filling bytes larger than sliced memory
        >>> xu[0] = b'123'
        Traceback (most recent call last):
        ...
        ValueError: 'int' is not supported to access 'XU'
        >>> xu[-99:] = b'123'
        Traceback (most recent call last):
        ...
        IndexError: Illegal index on memoryview
        >>> xu.b = 9999
        Traceback (most recent call last):
        ...
        ValueError: pack(): number does not fit within word_size [0, 9999, 256]
    """

    _fields_: list[tuple[str, PwnType]]
    """
    A ``list`` of types in the union. The type is described in a ``tuple``, the first
    element is member name, and the secone one is member type.

    .. note::
        Bitfield is not supported for :py:class:`CUnion` yet, if you do have this
        kind of niche demand, please file an issue.

    .. important::
        Child class must fill this field.
    """
    _pv_variable: bool
    """
    For :py:class:`CUnion`, **variable** means every member in the union is variable.
    For variable union, the actual length is determined by the size of ``view``.
    If the internal field is variable, the field can access the ``view`` of
    :py:class:`CUnion`. This variable is injected when running
    :py:meth:`CUnion._calc_layout` first time.
    """
    _pv_components: dict[str, PwnValue]  # dict is ordered by insertion from py3.7

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CUnion subclass must define _fields_')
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
        if '_pv_components' not in self.__dict__ or name not in self._pv_components:
            return object.__setattr__(self, name, value)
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
