from typing import Any

from pwnlib.util.c_primitives.c_base import PwnValue


class CompositeType(PwnValue):
    """
    The base class of ``CStruct``, ``CArray`` and ``CUnion``.
    """
    _align_: int
    _variable: bool

    def _get_self(self) -> Any:
        return self
