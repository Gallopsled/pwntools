from enum import Enum, Flag, IntEnum, IntFlag
from io import TextIOBase
from typing import Any, Generic, overload

from pwnlib.util.c_primitives.c_base import (
    BytesLike,
    PwnType,
    Layout,
    OSFingerprint,
    PwnValue,
    _type,
)
from pwnlib.util.c_primitives.c_scalar import CInt, ScalarType
from pwnlib.util.packing import pack, unpack


class CEnum(PwnValue):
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
        ...     _size_type_ = ScalarType.int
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

    _size_type_: type[CInt]
    """
    Defines how many bytes this enum takes. For enums marked with ``packed``,
    selected a minimum integer which can hold all values instead of the default
    ``int``.

    .. important::
        Child class must fill this field.
    """
    _disp_type_: type[IntEnum] | type[IntFlag]
    """
    The internal ``IntEnum`` type for display. When accessing the ``CEnum``, a new
    ``IntEnum`` will be initialized to resolve the value on the memory.

    .. important::
        Child class must fill this field.
    """

    def __init__(self, view: BytesLike | memoryview | None = None, ctx: OSFingerprint | None = None) -> None:
        if not hasattr(self, '_size_type_') or not hasattr(self, '_disp_type_'):
            msg = 'CEnum subclass must define _size_type_ and _disp_type_'
            raise NotImplementedError(msg)
        super().__init__(view, ctx)

    def _get_self(self) -> int:
        """
        Enums or flags are actually ``int``, so when they are accessed, return
        the unpacked value.
        """
        return self._unpack_view()

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        return cls._size_type_._get_layout(ctx)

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
        return self._unpack_view()

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, int):
            return int(self) == value
        return super().__eq__(value)

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        _, separator, _ = PwnValue._print_setup[v]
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
        ...     _size_type_ = ScalarType.int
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

    _size_type_: type[CInt]
    """
    Defines how many bytes this flag takes.

    .. important::
        Child class must fill this field.
    """
    _disp_type_: type[IntFlag]
    """
    The internal ``IntFlag`` type for display. When accessing the ``CFlag``, a new
    ``IntFlag`` will be initialized to resolve the value on the memory.

    .. important::
        Child class must fill this field.
    """

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        _, separator, _ = PwnValue._print_setup[v]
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
