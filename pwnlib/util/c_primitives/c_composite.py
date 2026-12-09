from collections.abc import Iterator
from typing import TypeVar

from pwnlib.util.c_primitives.c_base import PwnValue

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
