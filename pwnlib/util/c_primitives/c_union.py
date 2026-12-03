from collections import OrderedDict
from io import TextIOBase
from typing import Any, overload

from pwnlib.util.c_primitives.c_array import CArray
from pwnlib.util.c_primitives.c_base import (
    BytesLike,
    CompCValue,
    CompositeType,
    CType,
    Layout,
    OSFingerprint,
    PwnType,
    _align_up,
    _type,
)
from pwnlib.util.c_primitives.c_scalar import ScalarType
from pwnlib.util.packing import unpack


class CUnion(CompositeType):
    r"""
    Base type of C union. Like struct, you can access members with dot or like
    ``dict``. E.g., to access ``sival_int`` in a ``sigval`` instance, one can write
    ``val.sival_int`` or ``val['sival_int']``. To get bytes representation of
    ``sival_int``, write ``val[:4]``. See examples below.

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
        >>> len(mk_anonymous_cunion([('a', mk_anonymous_cchararray(5)), ('b', ScalarType.int)])())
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
    element is member name, and the secone one is member type. Note that bitfield is
    not supported.
    """
    _components: OrderedDict[str, CompCValue]

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CUnion subclass must define _fields_')
        super().__init__(view, ctx)

        self._components = OrderedDict()
        for field in self._fields_:
            field_t = field[1]
            layout = field_t._get_layout(self._ctx)
            if issubclass(field_t, CArray) and layout.size == 0:
                layout.size = self._len
            self._components[field[0]] = field_t(self._view[: layout.size])

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        elem_layouts = [field[1]._calc_layout(ctx) for field in cls._fields_]
        if hasattr(cls, '_align_'):
            align = cls._align_
        else:
            align = max(layout.align for layout in elem_layouts)
        size = max(layout.size for layout in elem_layouts)
        return Layout(_align_up(size, align), align)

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
        step, separator, opening_separator = PwnType._print_setup[v]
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


def mk_anonymous_cunion(fields: list[tuple[str, CType]]) -> type[CUnion]:
    """
    Factory function to generate an anonymous ``CUnion``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cunion([('x', ScalarType.int), ('y', ScalarType.char)])()
        {
          x = 0x0,
          y = 0x0,
        }
    """
    return type('AnonymousCUnion', (CUnion,), {'_fields_': fields})
