r"""
Necessary components constructing :class:`~pwnlib.util.c_primitives.c_base.PwnValue`
and its subclasses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeAlias

if TYPE_CHECKING:
    from pwnlib.util.c_primitives.c_base import PwnValue

BytesLike: TypeAlias = str | bytes | bytearray
PwnType: TypeAlias = type['PwnValue']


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


def _align_up(n: int, align: int) -> int:
    """
    A convenient function to align up ``n`` to the ``align`` boundary.

    Examples:
        >>> _align_up(5, 4)
        8
    """
    return (n + align - 1) // align * align


@dataclass(slots=True, frozen=True)
class OSFingerprint:
    """
    A simple dataclass to capture the context when initializing structures.
    """

    arch: str
    os: str
    bits: int
    endian: str


@dataclass(slots=True)
class BitField:
    """
    A simple dataclass to help defining and processing integer bitfields. Only
    used in ``CStruct``.
    """

    start: int
    """
    The bit index of the lowest bit, relative to the storage unit selected by
    :meth:`~pwnlib.util.c_primitives.c_struct.CStruct._calc_layout`. For normal structs
    this is the aligned declared-type container, so it can be greater than 7.
    """
    length: int
    """
    How many bits the bitfield takes.
    """
    mask: int = field(init=False, repr=False)
    """
    The mask covering every bit of the bitfield within the holding integer.
    For example, ``start=4``, ``length=4`` generates ``mask=0xf0``.
    """

    def __post_init__(self) -> None:
        self.mask = ((1 << self.length) - 1) << self.start

    def extract(self, word: int) -> int:
        """
        Read the value of the bitfield out of ``word``, the integer holding it.
        """
        return (word & self.mask) >> self.start

    def insert(self, word: int, value: int) -> int:
        """
        Return ``word`` with the bitfield replaced by ``value``. ``value`` is stored
        as an unsigned number, so a negative ``value`` wraps within the bitfield.

        Raises:
            ValueError: ``value`` does not fit in the bitfield.
        """
        lowmask = self.mask >> self.start
        real_value = value if value >= 0 else value + lowmask + 1
        if real_value < 0 or real_value > lowmask:
            raise ValueError(f'{value=} is out of [0, {lowmask}]')
        return (word & ~self.mask) | ((value & lowmask) << self.start)


@dataclass(match_args=False, slots=True)
class Layout:
    """
    A simple dataclass to record the layout of a type. Then the type will cache
    the layout to speed up later access.
    """

    size: int
    """
    How many bytes does the type occupies.
    """
    align: int
    """
    The alignment requirement for the type.
    """
    offsets: dict[str, int] = field(default_factory=dict)
    """
    The cache for field offsets in the struct. Only filled in when
    constructing ``CStruct``, hence empty for every other type.
    """
    bitfields: dict[str, BitField] = field(default_factory=dict)
    """
    The cache for bitfield instances, generated during layout initialization
    and used when creating ``CInt`` instances. Only filled in when
    constructing ``CStruct``.
    """
