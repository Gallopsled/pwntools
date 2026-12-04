from collections import OrderedDict
from io import TextIOBase
from typing import Any, overload

from pwnlib.context import context
from pwnlib.util.c_primitives.c_array import CArray
from pwnlib.util.c_primitives.c_base import (
    BitFieldType,
    BytesLike,
    PwnType,
    Layout,
    OSFingerprint,
    PwnValue,
    _align_up,
    _type,
)
from pwnlib.util.c_primitives.c_composite import CompositeType
from pwnlib.util.c_primitives.c_scalar import CInt, ScalarType
from pwnlib.util.packing import unpack


class CStruct(CompositeType):
    r"""
    Base type of C structure. A structure can be accessed like member, or ``dict``.
    E.g., to access flags in a FILE struct instance one can write ``file._flags`` or
    ``file['_flags']``. To get bytes representation of flags, write ``file[:4]``.
    See examples below.

    Examples:

        Implement a basic C string struct with overlapped field:

        >>> from pwnlib.util.c_primitives import *
        >>> class CString(CStruct):
        ...     _fields_ = [
        ...         ('size', ScalarType.uint),
        ...         ('flag', ScalarType.char, 3, 3),
        ...         ('string', ScalarType.void_p),
        ...     ]
        ...     # recommends adding type hints to enable LSP auto completion
        ...     size: int
        ...     flag: int
        ...     string: int
        ...
        >>> context.clear(arch='amd64')
        >>> cstr = CString()
        >>> cstr.size = 0x12345678
        >>> cstr.flag
        18
        >>> cstr.string = 0x7f9843040440
        >>> cstr
        {
          +0x0 size = 0x12345678,
          +0x3 flag = 0x12 '\x12',
          +0x8 string = 0x7f9843040440,
        }
        >>> bytes(cstr)
        b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'
        >>> len(cstr)
        16
        >>> print(cstr)
        {0x12345678, '\x12', 0x7f9843040440}
        >>> cstr2 = CString(memoryview(b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'))
        >>> cstr == cstr2
        True
        >>> cstr == b'xV4\x12\x00\x00\x00\x00@\x04\x04C\x98\x7f\x00\x00'
        True
        >>> cstr['flag'] = b'\xab'
        >>> cstr[3:4]
        b'\xab'
        >>> hex(cstr['size'])
        '0xab345678'
        >>> cstr.struntil('string')
        b'xV4\xab\x00\x00\x00\x00'
        >>> cstr.str
        Traceback (most recent call last):
        ...
        AttributeError: 'CString' object has no attribute 'str'
        >>> cstr['str']
        Traceback (most recent call last):
        ...
        AttributeError: 'CString' object has no attribute 'str'
        >>> cstr.offsetof('flag')
        3
        >>> cstr.offsetof('length')
        Traceback (most recent call last):
        ...
        ValueError: 'length' is not exist in 'CString'

        Bitfield is also supported. Bitfield implementation has some known caveats,
        please refer to :py:attr:`pwnlib.util.c_primitives.CStruct._fields_`.

        >>> class StructA(CStruct):
        ...     _fields_ = [
        ...         ('f1', (ScalarType.int, 3)),
        ...         ('f2', (ScalarType.int, 5)),
        ...         ('f3', (ScalarType.int, 24), 4, 4),
        ...         ('f4', ScalarType.char, 7, 7),
        ...         ('f5', (ScalarType.uint, 20)),
        ...         ('f6', ScalarType.byte),
        ...         ('f7', (ScalarType.uint, 10)),
        ...     ]
        ...
        >>> class StructB(CStruct):
        ...     _fields_ = [
        ...         ('fa', (ScalarType.int, 25)),
        ...         ('fb', (ScalarType.ulonglong, 32)),
        ...         ('fc', (ScalarType.ulonglong, 48)),
        ...     ]
        ...
        >>> a = StructA()
        >>> a.offsetof('f1') == a.offsetof('f2') == 0
        True
        >>> a.f1 = 3
        >>> a.f2 = 3
        >>> a[4:8] = b'\xab\xcd\xef\x89'
        >>> hex(a.f3)
        '0xefcdab'
        >>> hex(a.f4)
        '0x89'
        >>> a[:4]
        b'\x1b\x00\x00\x00'
        >>> a.offsetof('f5')
        8
        >>> b = StructB()
        >>> len(b)
        16
        >>> b.fa = -1
        >>> b.fb = 0x10101010
        >>> hex(b.fa)
        '0x1ffffff'
        >>> hex(b.fb)
        '0x10101010'
        >>> b.fb = b''
        >>> b[:8]
        b'\x00\x00\x00\x00\x00\x00\x00\x00'
        >>> b.offsetof('fa') == b.offsetof('fb') == 0 and b.offsetof('fc') == 8
        True
        >>> mk_anonymous_cstruct([('x', (ScalarType.uchar, 9))])()
        Traceback (most recent call last):
        ...
        ValueError: Field 'x' takes bitsmore than it can hold (9 bits)
        >>> mk_anonymous_cstruct([('x', (mk_anonymous_carray(ScalarType.int, 1), 1))])()
        Traceback (most recent call last):
        ...
        ValueError: Only integer type supports bitfield
        >>> mk_anonymous_cstruct([('x', (ScalarType.uchar, 0))])()
        Traceback (most recent call last):
        ...
        ValueError: Only anonymous field ('') with bitlen == 0 is allowed to place a new field
        >>> mk_anonymous_cstruct([('', (ScalarType.uchar, 0))])()
        Traceback (most recent call last):
        ...
        ValueError: No effective field in the struct
        >>> bad_value = mk_anonymous_cstruct([('x', (ScalarType.uchar, 3))])()
        >>> bad_value.x = 8
        Traceback (most recent call last):
        ...
        ValueError: value=8 is out of [0, 7]
    """

    _fields_: list[tuple[str, BitFieldType] | tuple[str, BitFieldType, int, int]]
    """
    A ``list`` of struct members. If the struct is not packed, and you would like to
    calculate offsets automatically, then fill out members with 2-element tuples,
    member name and the member type.

    If the struct is packed, you would need to fill out all members with 4-element
    tuples, member name, member type, offset for 64-bit targets and offset for 32-bit
    targets.

    To support bitfield in C, the second element, member type, can be a tuple consisting
    of a :class:`pwnlib.util.c_primitives.ScalarType` and an ``int`` to indicate how
    many bits the member takes. Alternatively, you can use ``@`` on a ``ScalarType`` to
    simplify bitfield representation like ``(ScalarType.int, 24)``.

    .. note::
        Bitfield size is inconsistent with compilers, e.g. ``int : 24``, which should
        take only 3 bytes, is calculated as 4 bytes here. To emulate correct layout,
        you may specify the element after bitfield explicitly. And writing bytes to
        bitfield always fills the whole number container, instead of the bits that
        bitfields holds.

    Please refer to :class:`pwnlib.util.c_primitives.CStruct` for examples.
    """
    _components: OrderedDict[str, PwnValue]
    _len: int
    _offsets32_: dict[str, int]
    """
    32-bit cache for member offsets in the struct. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _offsets64_: dict[str, int]
    """
    64-bit cache for member offsets in the struct. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _bitfields32_: dict[str, tuple[int, int]]
    """
    32-bit cache for bitfields information. The key is member name, and value is a
    tuple consisting of ``bit_start`` and ``bitlen``. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _bitfields64_: dict[str, tuple[int, int]]
    """
    64-bit cache for bitfields information. The key is member name, and value is a
    tuple consisting of ``bit_start`` and ``bitlen``. This dict is dynamically
    constructed during ``_calc_size``.
    """
    _int_offsets: dict[str, int]
    _int_bitfields: dict[str, tuple[int, int]]
    _align_: int
    _packed_: bool = False

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CStruct subclass must define _fields_')
        if self._packed_ and hasattr(self, '_align_') and self._align_ != 1:
            raise AttributeError(
                f"{_type(self)} can't be packed with alignment={self._align_}",
            )
        super().__init__(view, ctx)

        self._int_offsets = type(self)._get_layout(ctx).offsets
        self._components = OrderedDict()
        for field in self._fields_:
            name = field[0]
            field_t = field[1]
            off = self._int_offsets[name]
            bitstart = None
            bitlen = None
            if isinstance(field_t, tuple):  # bitfield
                field_t = field_t[0]
                off, bitstart, bitlen = off
            size = field_t._get_layout(self._ctx).size
            if issubclass(field_t, CArray) and size == 0:
                self._components[name] = field_t(self._view[off:], self._ctx)
            elif bitstart is not None:
                self._components[name] = field_t(
                    self._view[off : off + size],
                    self._ctx,
                    bitstart,
                    bitlen,
                )
            else:
                self._components[name] = field_t(
                    self._view[off : off + size],
                    self._ctx,
                )

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        size = 0
        struct_align = 0
        offsets: dict[str, int | tuple[int, int, int]] = {}

        max_align = 1 if cls._packed_ else 0x100  # larger than any alignment
        bitstart = 0
        is64b = ctx.bits == 64
        for idx, field in enumerate(cls._fields_):
            field_t = field[1]
            if isinstance(field_t, type):
                # not bitfield
                bitstart = 0
                layout = field_t._get_layout(ctx)
                int_align = min(layout.align, max_align)
                if len(field) == 4:
                    offset = field[2] if is64b else field[3]
                else:
                    offset = _align_up(size, int_align)
                offsets[field[0]] = offset

            elif isinstance(field_t, tuple):
                # bitfield
                bitlen = field_t[1]
                field_t = field_t[0]
                layout = field_t._get_layout(ctx)
                int_align = min(layout.align, max_align)
                max_bitlen = layout.size * 8
                # fmt: off
                if bitlen == 0:
                    if field[0]:
                        raise ValueError("Only anonymous field ('') with "
                                         "bitlen == 0 is allowed to place a "
                                         "new field")
                    bitstart = 0
                    continue
                if not issubclass(field_t, CInt):
                    raise ValueError('Only integer type supports bitfield')
                if bitlen > max_bitlen or bitlen < 0:
                    raise ValueError(f"Field '{field[0]}' takes bits"
                                     f"more than it can hold ({bitlen} bits)")
                # fmt: on

                if bitstart + bitlen > max_bitlen or len(field) == 4:
                    # the previous container can't hold current bitfield
                    # or user set explicit offset
                    bitstart = 0

                if len(field) == 4:
                    offset = field[2] if is64b else field[3]
                    # explicit alignment, don't re-align when updating size
                    int_align = 1
                elif bitstart and bitlen:
                    # adjacent bitfields and they are fit in one real field
                    # bitstart != 0 ensures idx - 1 is accessible
                    prev_field = cls._fields_[idx - 1][0]
                    offset = offsets[prev_field][0]
                else:
                    offset = _align_up(size, int_align)
                if field[0]:  # skip recording if it's anonymous
                    offsets[field[0]] = (offset, bitstart, bitlen)
                bitstart += bitlen

            # struct { long x:4; int y:8; } may lead to size decrease
            size = max(size, _align_up(offset + layout.size, int_align))
            struct_align = max(struct_align, layout.align)

        if struct_align == 0:
            raise ValueError('No effective field in the struct')
        align = min(struct_align, max_align)
        return Layout(_align_up(size, align), align, offsets)

    def _get_int(self, field: str) -> int:
        """
        A specific getter for accessing ScalarType field in CStruct to support bitfield
        and general number.

        Arguments:
            field: The field name in the struct. The field name must be checked that
                   it's a member in the struct.

        Returns:
            The result read from underlying memory view.
        """
        bit_pair = self._int_bitfields.get(field)
        off = self._int_offsets[field]
        size = self._components[field]
        assert isinstance(size, int)
        raw_val = unpack(bytes(self._view[off : off + size]), size * 8)
        if not bit_pair:
            return raw_val
        bitstart, bitlen = bit_pair
        raw_val >>= bitstart
        return raw_val & ((1 << bitlen) - 1)

    def __setattr__(self, name: str, value: Any, /) -> None:
        if '_components' not in self.__dict__ or name not in self._components:
            return object.__setattr__(self, name, value)
        rhs = self._components[name]
        if isinstance(rhs, int):
            if isinstance(value, int) and (bit_pair := self._int_bitfields.get(name)):
                bitstart, bitlen = bit_pair
                if value < 0:
                    # need positive value to make following logic work
                    value += 1 << bitlen
                if value.bit_length() > bitlen or value < 0:
                    raise ValueError(f"value can not fit in bitfield '{name}'")
                off = self._int_offsets[name]
                old = unpack(bytes(self._view[off : off + rhs]), rhs * 8)
                mask = ((1 << bitlen) - 1) << bitstart
                value = (value << bitstart) | (old & ~mask)

            if not self._set_int_from(self._int_offsets[name], rhs, value):
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(value)}")
        else:  # isinstance(rhs, PwnValue)
            typ = rhs._copy_from(value)
            if typ is not None:
                raise ValueError(f"Can't set {_type(self)}.{name} with {_type(typ)}")

    def __getattr__(self, name: str) -> PwnValue:
        if '_components' not in self.__dict__ or name not in self._components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        return self._components[name]._get_self()  # PwnValue

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: str) -> PwnValue: ...

    def __getitem__(self, key: Any) -> Any:
        b = self._get_slice(key)
        if b is not None:
            return b
        if isinstance(key, str):
            return getattr(self, key)

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: str, value: PwnValue) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if self._set_slice(key, value):
            return

        if isinstance(key, str):
            setattr(self, key, value)
            return

        raise ValueError(f"Can not access struct with '{_type(key)}' subscript")

    def offsetof(self, field_name: str) -> int:
        """
        Get the offset of some member from struct start.

        Arguments:
            field_name: The name of a member exists in the struct.

        Returns:
            The offset from start.

        Raises:
            ValueError: ``field_name`` is not exist in the struct.
        """
        if field_name not in self._components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        off = self._int_offsets[field_name]
        if isinstance(off, int):
            return off
        # isinstance(off, tuple[int, int, int])
        return off[0]

    def struntil(self, field_name: str) -> bytes:
        """
        Get sealed buffer until the member.

        Arguments:
            field_name: The name of a member exists in the struct.

        Returns:
            A ``bytes`` slice starts from struct beginning and ends at the member. The
            member is excluded.

        Raises:
            ValueError: ``field_name`` is not exist in the struct.
        """
        if field_name not in self._components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        return bytes(self._view[: self._int_offsets[field_name]])

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnValue._print_setup[v]
        # use max offset as width
        w = max(len(hex(off)) for off in self._int_offsets.values()) + 1
        s.write('{')
        s.write(opening_separator)
        indent += step
        for field, value in self._components.items():
            off = self._int_offsets[field]
            s.write(' ' * indent)
            if v:
                s.write(f'{off:<+#{w}x} {field} = ')
            if isinstance(value, PwnValue):
                value._print_to_stream(s, v, indent)
            else:  # isinstance(value[0], int)
                unpacked = self._get_int(field)
                s.write(f'{unpacked:#x},')
                s.write(separator)
        PwnValue._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('},')
        s.write(separator)


def mk_anonymous_cstruct(
    fields: list[tuple[str, PwnType] | tuple[str, PwnType, int, int]],
) -> type[CStruct]:
    """
    Factory function to generate an anonymous ``CStruct``.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> mk_anonymous_cstruct([('aaa', ScalarType.int)])()
        {
          +0x0 aaa = 0x0,
        }
    """
    return type('AnonymousCStruct', (CStruct,), {'_fields_': fields})
