r"""
The base class of composite types in C. Please refer to
:class:`~pwnlib.util.c_primitives.c_array.CArray`,
:class:`~pwnlib.util.c_primitives.c_struct.CStruct` and
:class:`~pwnlib.util.c_primitives.c_union.CUnion` for details.

Coverage tests:
    >>> from pwnlib.util.c_primitives import *
    >>> from pwnlib.util.c_primitives.c_composite import CompositeType
    >>> struct = mk_anonymous_cstruct([('x', ScalarType.int)])()
    >>> CompositeType._get_self(struct) is struct
    True
    >>> CompositeType.__iter__(struct)
    Traceback (most recent call last):
    ...
    NotImplementedError
    >>> CompositeType.__reversed__(struct)
    Traceback (most recent call last):
    ...
    NotImplementedError
    >>> CompositeType.__contains__(struct, 'x')
    Traceback (most recent call last):
    ...
    NotImplementedError
"""

from collections.abc import Iterator
from typing import TypeVar

from pwnlib.util.c_primitives.c_base import PwnValue

#: The concrete composite type returned when accessing a nested member.
CompositeT = TypeVar('CompositeT', bound='CompositeType')


class CompositeType(PwnValue):
    """
    The base class of ``CStruct``, ``CArray`` and ``CUnion``.
    """

    _pv_variable: bool
    """
    Only composite type can be variable-length. This is injected into class
    when running ``_calc_layout``.
    """

    def _get_self(self: CompositeT) -> CompositeT:
        """
        For composite types, as they are containers, so themselves should be
        returned for further dot accesses.
        """
        return self

    def __iter__(self) -> Iterator:
        raise NotImplementedError

    def __reversed__(self) -> Iterator:
        raise NotImplementedError

    def __contains__(self, item) -> bool:
        raise NotImplementedError
