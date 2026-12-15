from enum import Enum, Flag, IntEnum, IntFlag
from io import TextIOBase
from typing import Any, Generic, TypeVar, overload

from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_scalar import CInt, ScalarType
from pwnlib.util.c_primitives.helpers import (
    BytesLike,
    Layout,
    OSFingerprint,
    PwnType,
    _type,
)
from pwnlib.util.packing import pack, unpack


CEnumT = TypeVar('CEnumT', bound='CEnum')


class CEnum(PwnValue):
    r"""
    Base type of a C enum. This can be used to beautify struct output.
    Enum members should be defined inline inside the :class:`CEnum` subclass
    body.

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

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
        1
        >>> print(e[0])
        1
        >>> e[0] = 233
        >>> e[0]
        233
        >>> e[:1] = b'\x02'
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
    _enum_base_: type[IntEnum] | type[IntFlag] = IntEnum
    _enum_type_: type[IntEnum] | type[IntFlag]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        members = {
            name: value
            for name, value in vars(cls).items()
            if isinstance(value, int)
            and not (name.startswith('_') and name.endswith('_'))
        }
        if not members:
            return

        cls._enum_type_ = cls._enum_base_(cls.__name__, members)
        for name, member in cls._enum_type_.__members__.items():
            setattr(cls, name, member)

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_size_type_') or not hasattr(self, '_enum_type_'):
            msg = 'CEnum subclass must define _size_type_ and enum members'
            raise NotImplementedError(msg)
        super().__init__(view, ctx)

    def _get_self(self) -> int:
        """
        Since CEnum and CFlag is basically an integer, user expects getting an
        integer when accessed.
        """
        return self._unpack_view()

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        return cls._size_type_._get_layout(ctx)

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, an int, or an object of the same type.
        Because :py:class:`CEnum` or :py:class:`CFlag` is just a container to
        hold an integer, ``int`` is acceptable.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, int):
            self._pack_view(value)
            return None
        return super()._copy_from(value)

    def __int__(self) -> int:
        return self._unpack_view()

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, int):
            return int(self) == value
        return super().__eq__(value)

    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        val = int(self)
        try:
            member = self._enum_type_(val)
        except ValueError:
            s.write(hex(val))
        else:
            if v:
                s.write(f'{val:#x} {member!r}')
            else:
                formatter = Flag if isinstance(member, Flag) else Enum
                s.write(f'{val:#x} <{formatter.__str__(member)}>')


class CFlag(CEnum):
    """
    Base type of a C flag. This can be used to beautify struct output.
    Flag members should be defined inline inside the :class:`CFlag` subclass
    body.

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
        1
        >>> f[0] = XFlag.X2
        >>> print(f[0])
        2
        >>> int(f[0])
        2
        >>> f[0] == 2
        True
        >>> f[:1].hex()
        '02'
    """

    _enum_base_ = IntFlag
