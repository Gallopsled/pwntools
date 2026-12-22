"""
Specialized enum and flag implementation for constructing types. Please refer to
:class:`~pwnlib.util.c_primitives.c_enum.CEnum` and
:class:`~pwnlib.util.c_primitives.c_enum.CFlag` for details. Some edge cases are
covered by following doctests.

Coverage tests:
    Tests for CEnum.__init__:

    >>> from pwnlib.util.c_primitives import *
    >>> class Broken(CEnum):
    ...     _size_type_ = ScalarType.uint
    ...
    >>> Broken()
    Traceback (most recent call last):
    ...
    NotImplementedError: CEnum subclass must define _size_type_ and enum members
"""

from enum import Enum, EnumMeta, Flag, IntEnum, IntFlag
from io import TextIOBase
from typing import Any, Generic, TypeVar, overload

from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_scalar import CInt, ScalarType
from pwnlib.util.c_primitives.helpers import (
    BitField,
    BytesLike,
    Layout,
    OSFingerprint,
    _type,
)
from pwnlib.util.packing import pack, unpack


CEnumT = TypeVar('CEnumT', bound='CEnum')


class CEnum(PwnValue):
    r"""
    Base type of a C enum. This can be used to beautify struct output. If the integer
    unpacked from memory view does match an enum, the enum will be printed, or else
    only the hex number is printed. Enum members should be defined inline inside the
    :class:`~pwnlib.util.c_primitives.c_enum.CEnum` subclass body.

    Set :attr:`~pwnlib.util.c_primitives.c_enum.CEnum._size_type_` to a subclass of
    :class:`~pwnlib.util.c_primitives.c_scalar.CInt` to indicate the amount of bytes
    the enum actually takes. For normal enums, it should be ``int``, but packed enums
    may have smaller storage unit, so ``byte`` may be used. When defining enum in
    :class:`~pwnlib.util.c_primitives.c_struct.CStruct`, an optional bit length is
    allowed, see examples below.

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> class Ops(CEnum):
        ...     _size_type_ = ScalarType.uint8_t
        ...     MOV = 0
        ...     ADD = 1
        ...     SUB = 2
        ...     MUL = 3
        ...     DIV = 4
        ...     MOD = 5
        ...     OR = 6
        ...     AND = 7
        ...     NOT = 8
        ...     XOR = 9
        ...     NEG = 10
        ...     JMP = 11
        ...     CALL = 12
        ...
        >>> Ops(b'\x01') == Ops.ADD
        True
        >>> class insn(CStruct):
        ...     _fields_ = [
        ...         ('op', Ops),
        ...         ('r1', (ScalarType.uint8_t, 4)),
        ...         ('r2', (ScalarType.uint8_t, 4)),
        ...         ('imm', ScalarType.uint16_t),
        ...     ]
        >>> print(insn(b'\xaa\x43\x00\x00'))
        {0xaa, 0x3, 0x4, 0x0}
        >>> instruction = insn()
        >>> instruction.op = Ops.CALL
        >>> instruction.imm = 0x1337
        >>> bytes(instruction)
        b'\x0c\x007\x13'
        >>> instruction
        {
          +0x0 op = 0xc <Ops.CALL: 12>,
          +0x1 r1 = 0x0,
          +0x1 r2 = 0x0,
          +0x2 imm = 0x1337,
        }
    """

    _size_type_: type[CInt]
    """
    Defines how many bytes this enum takes. For enums marked with ``packed``,
    selected a minimum integer which can hold all values instead of the default
    ``int``.

    .. important::
        Child class must fill this field.
    """
    _pv_integer: CInt
    _enum_base_: EnumMeta = IntEnum
    _enum_type_: type[Enum]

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
        bitfield: BitField | None = None,
    ) -> None:
        if not hasattr(self, '_size_type_') or not hasattr(self, '_enum_type_'):
            msg = 'CEnum subclass must define _size_type_ and enum members'
            raise NotImplementedError(msg)
        super().__init__(view, ctx)
        self._pv_integer = self._size_type_(self._pv_view, ctx, bitfield)

    def _get_self(self) -> int:
        """
        Since CEnum and CFlag is basically an integer, user expects getting an
        integer when accessed.
        """
        return self._pv_integer._get_self()

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        layout = cls._size_type_._get_layout(ctx)
        return Layout(layout.size, layout.align)

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, an int, or an object of the same type.
        Because :class:`~pwnlib.util.c_primitives.c_enum.CEnum` or
        :class:`~pwnlib.util.c_primitives.c_enum.CFlag` is just a container to hold an
        integer, ``int`` is acceptable.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        return self._pv_integer._copy_from(value)

    def __int__(self) -> int:
        return int(self._pv_integer)

    def __eq__(self, value: object, /) -> bool:
        return self._pv_integer == value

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
    If the integer unpacked from memory view does match some flags, the flags will
    be printed, or else only the hex number is printed. Flag members should
    be defined inline inside the :class:`~pwnlib.util.c_primitives.c_enum.CFlag`
    subclass body.

    Set :attr:`~pwnlib.util.c_primitives.c_enum.CEnum._size_type_` to a subclass of
    :class:`~pwnlib.util.c_primitives.c_scalar.CInt` to indicate the amount of bytes
    the flag actually takes. When defining enum in
    :class:`~pwnlib.util.c_primitives.c_struct.CStruct`, an optional bit length is
    allowed, see examples below.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> from pwnlib.context import context
        >>> class MapFlag(CFlag):
        ...     _size_type_ = ScalarType.int16_t
        ...     FILE = 0
        ...     SHARED = 1
        ...     PRIVATE = 2
        ...     DROPPABLE = 8
        ...     FIXED = 0x10
        ...     ANON = 0x20
        ...     _32BIT = 0x40
        ...     ABOVE4G = 0x80
        ...     GROWSDOWN = 0x100
        ...     DENYWRITE = 0x800
        ...
        >>> class ProtFlag(CFlag):
        ...     _size_type_ = ScalarType.int16_t
        ...     NONE = 0
        ...     READ = 1
        ...     WRITE = 2
        ...     EXEC = 4
        ...
        >>> class MMapRequest(CStruct):
        ...     _fields_ = [
        ...         ('addr', ScalarType.void_p),
        ...         ('length', ScalarType.size_t),
        ...         ('prot', (ProtFlag, 3)),
        ...         ('flags', (MapFlag, 12)),
        ...         ('fd', ScalarType.int),
        ...         ('offset', ScalarType.long),
        ...     ]
        ...
        >>> context.clear(arch='amd64')
        >>> req = MMapRequest()
        >>> req.length = 0x1000
        >>> req.fd = -1
        >>> req.offset = 0
        >>> req.prot = ProtFlag.READ | ProtFlag.WRITE
        >>> req.flags = MapFlag.ANON | MapFlag.PRIVATE | MapFlag.DENYWRITE
        >>> req
        {
          +0x0  addr = 0x0,
          +0x8  length = 0x1000,
          +0x10 prot = 0x3 <ProtFlag.READ|WRITE: 3>,
          +0x10 flags = 0x822 <MapFlag.PRIVATE|ANON|DENYWRITE: 2082>,
          +0x14 fd = -0x1,
          +0x18 offset = 0x0,
        }
        >>> print(req)
        {0x0, 0x1000, 0x3 <ProtFlag.READ|WRITE>, 0x822 <MapFlag.PRIVATE|ANON|DENYWRITE>, -0x1, 0x0}
        >>> context.clear()
    """

    _enum_base_ = IntFlag
