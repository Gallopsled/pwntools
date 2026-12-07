from typing import TypeVar

from pwnlib.util.c_primitives.c_base import PwnValue

CompositeT = TypeVar('CompositeT', bound='CompositeType')


class CompositeType(PwnValue):
    """
    The base class of ``CStruct``, ``CArray`` and ``CUnion``.
    """
    _align_: int
    _variable: bool

    def _get_self(self: CompositeT) -> CompositeT:
        return self
