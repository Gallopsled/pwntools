from collections import OrderedDict
from collections.abc import Iterator
from io import TextIOBase
from typing import Any, TypeAlias, overload

from pwnlib.context import context
from pwnlib.util.c_primitives.c_array import CArray
from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_composite import CompositeType
from pwnlib.util.c_primitives.c_scalar import UNALIGNED_TYPES, CInt, ScalarType
from pwnlib.util.c_primitives.helpers import (
    BitField,
    BytesLike,
    Layout,
    OSFingerprint,
    PwnType,
    _align_up,
    _type,
)

BitFieldType: TypeAlias = 'PwnType | tuple[PwnType, int]'


class CStruct(CompositeType):
    r"""
    Base type of C structure. A structure can be accessed like member, or ``dict``.
    E.g., to access flags in a FILE struct instance one can write ``file._flags`` or
    ``file['_flags']``. To get bytes representation of flags, write ``file[:4]``.
    See examples below.

    Layout dirty hacks:
        :py:meth:`CStruct._calc_layout` is ported from clang's Itanium record layout.
        The following ABI details are intentional and are needed to match the
        compiler:

        * Normal bitfields live in the aligned storage unit of their declared
          type.  ``BitField.start`` is relative to that unit and may be >= 8.
        * ``packed`` and Apple armv7 (APCS-GNU) bitfields are byte-addressed and
          may cross the declared type's storage unit.  Their view span may
          therefore differ from ``sizeof(type)``.
        * ARM/AArch64 Linux: anonymous and zero-width bitfields raise the
          struct's alignment to the declared type.
        * Apple armv7 (APCS-GNU): non-zero bitfields never raise struct
          alignment; zero-width bitfields use a fixed 4-byte boundary and do
          raise it, even when packed.
        * Apple arm64: zero-length bitfield alignment is disabled, so anonymous
          and zero-width fields do not raise struct alignment.  A zero-width
          field still aligns the next member's offset; an anonymous field still
          consumes bits.
        * A 4-tuple in ``_fields_`` pins a field's offset.  This is a
          c_primitives extension, not C.

        References:
            * https://github.com/llvm/llvm-project/blob/main/clang/lib/AST/RecordLayoutBuilder.cpp
            * https://github.com/llvm/llvm-project/blob/main/clang/lib/Basic/Targets/ARM.cpp
            * https://github.com/llvm/llvm-project/blob/main/clang/lib/Basic/Targets/AArch64.cpp

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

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
        ValueError: Field 'x' takes bits more than it can hold (9 bits)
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
    many bits the member takes. For instance,  ``(ScalarType.int, 24)``.

    .. note::
        Bitfield size is inconsistent with compilers, e.g. ``int : 24``, which should
        take only 3 bytes, is calculated as 4 bytes here. To emulate correct layout,
        you may specify the element after bitfield explicitly. And writing bytes to
        bitfield always fills the whole number container, instead of the bits that
        bitfields holds.

    Please refer to :class:`pwnlib.util.c_primitives.CStruct` for examples.

    .. important::
        Child class must fill this field.
    """
    _pv_variable: bool
    """
    For :py:class:`CStruct`, **variable** means the trailing field is variable.
    For variable struct, the actual length is determined by the size of ``view``.
    If the internal field is variable, the field can access the view of
    :py:class:`CStruct` starting from its offset. This variable is injected when
    running :py:meth:`CStruct._calc_layout` first time.
    """
    _pv_components: OrderedDict[str, PwnValue]
    _pv_offsets: dict[str, int]
    _packed_: bool = False
    """
    Determine if a struct is a ``packed`` struct (force setting internal alignment
    and external alignment to ``1``). If you have the niche demand to implement
    ``pack`` (``#pragma pack(2)``, for example), please file an issue.

    .. important::
        Child class may set the value to ``True`` to indicate a packed struct.
    """

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        if not hasattr(self, '_fields_'):
            raise NotImplementedError('CStruct subclass must define _fields_')
        # _align_ is non-inheritable; see PwnValue._align_.
        if self._packed_ and '_align_' in type(self).__dict__ and self._align_ != 1:
            raise AttributeError(
                f"{_type(self)} can't be packed with alignment={self._align_}",
            )
        super().__init__(view, ctx)

        layout = type(self)._get_layout(self._pv_ctx)
        self._pv_offsets = layout.offsets
        self._pv_components = OrderedDict()
        for field in self._fields_:
            name = field[0]
            if name not in self._pv_offsets:
                # Anonymous fields (bitfields, and the extension used for
                # explicit padding) reserve room but have no addressable value.
                continue
            field_desc = field[1]
            field_type: PwnType = (
                field_desc[0] if isinstance(field_desc, tuple) else field_desc
            )
            off = self._pv_offsets[name]
            size = field_type._get_layout(self._pv_ctx).size
            view = self._pv_view[off : off + size]
            if '_pv_variable' in field_type.__dict__ and field_type._pv_variable:
                value = field_type(self._pv_view[off:], self._pv_ctx)
            elif (bitfield := layout.bitfields.get(name)) is not None:
                assert issubclass(field_type, CInt)
                bfsz = (bitfield.start + bitfield.length + 7) // 8
                if off + size > self._pv_len or bfsz > size:
                    # Span may differ from sizeof(type); see CStruct
                    # "Layout dirty hacks" and UNALIGNED_TYPES.
                    view = self._pv_view[off : off + bfsz]
                    value = UNALIGNED_TYPES[bfsz](view, self._pv_ctx, bitfield)
                else:
                    value = field_type(view, self._pv_ctx, bitfield)
            else:
                value = field_type(view, self._pv_ctx)
            self._pv_components[name] = value

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        # ABI-specific bitfield rules and clang references are documented in
        # "Layout dirty hacks" in the CStruct docstring.
        size = 0
        struct_align = 1
        offsets: dict[str, int] = {}
        bitfields: dict[str, BitField] = {}

        # `struct_bits` is clang's DataSize in bits; `unfilled` is
        # UnfilledBitsInLastUnit.  A bitfield may share the tail of the current
        # storage unit, so both are needed during placement.
        struct_bits = 0
        unfilled = 0

        # ARM/AArch64/Darwin target flags; see CStruct "Layout dirty hacks".
        is_arm = ctx.arch in ('arm', 'thumb')
        is_aarch64 = ctx.arch == 'aarch64'
        is_darwin = ctx.os == 'darwin'
        is_windows = ctx.os == 'windows'
        # APCS zero-width marker; see CStruct "Layout dirty hacks".
        acps_zero = False

        last_sized_bitfield = False
        last_field_size = 0
        is_variable = False
        # Mirrors clang's MaxFieldAlignment: `packed` clamps every member to 1.
        # 0x100000 is a sentinel for "no pack limit"
        max_align = 1 if cls._packed_ else 0x100000
        # Only the explicit 4-tuple offset extension needs this
        is64b = ctx.bits == 64
        for field in cls._fields_:
            field_desc = field[1]
            if isinstance(field_desc, type):
                # not bitfield
                field_type = field_desc
                bitstart = 0
                layout = field_type._get_layout(ctx)
                int_align = min(layout.align, max_align)
                if len(field) == 4:
                    # c_primitives extension: a 4-tuple pins the offset.  Do not
                    # move the cursor backwards, because explicit fields may
                    # deliberately overlap earlier ones.
                    offset = field[2] if is64b else field[3]
                    struct_bits = max(struct_bits, (offset + layout.size) * 8)
                else:
                    offset = _align_up((struct_bits + 7) // 8, int_align)
                    struct_bits = (offset + layout.size) * 8

                # An anonymous field only reserves space; it is not an
                # addressable member.
                if field[0]:
                    offsets[field[0]] = offset

                unfilled = 0
                struct_align = max(struct_align, layout.align)
                is_variable = (
                    '_pv_variable' in field_type.__dict__ and field_type._pv_variable
                )
                last_sized_bitfield = False
                continue

            if not isinstance(field_desc, tuple) or len(field_desc) != 2:
                raise TypeError(f'Invalid field descriptor: {field!r}')

            # bitfield
            bitlen = field_desc[1]
            field_type = field_desc[0]
            layout = field_type._get_layout(ctx)
            int_align = min(layout.align, max_align)
            unit_bits = layout.size * 8
            # fmt: off
            if not issubclass(field_type, CInt):
                raise ValueError('Only integer type supports bitfield')
            if bitlen > unit_bits or bitlen < 0:
                raise ValueError(f"Field '{field[0]}' takes bits "
                                 f"more than it can hold ({bitlen} bits)")
            if bitlen == 0 and field[0]:
                raise ValueError("Only anonymous field ('') with bitlen == 0 "
                                 "is allowed to place a new field")
            # fmt: on

            if is_windows:
                # MSVC struct layout
                if bitlen == 0:
                    # Zero-width bitfield ABI rule; see CStruct "Layout dirty hacks".
                    if is_windows and not last_sized_bitfield:
                        continue
                    last_sized_bitfield = False

                    unit_align = min(layout.align, max_align)
                    next_free = _align_up((struct_bits + 7) // 8, unit_align) * 8

                    struct_bits = next_free
                    unfilled = 0

                    struct_align = max(struct_align, layout.align)
                    continue

                # Non-zero-width bitfield ABI rule
                align_bits = layout.align * 8
                next_free = struct_bits - unfilled

                msvc_need_unit = (
                    not last_sized_bitfield
                    or layout.size != last_field_size
                    or bitlen > unfilled
                )

                if len(field) == 4:
                    # c_primitives extension: a 4-tuple pins the bitfield's
                    # storage-unit offset instead of letting the ABI place it.
                    next_free = (field[2] if is64b else field[3]) * 8
                elif msvc_need_unit:
                    unit_align = min(layout.align, max_align)
                    next_free = _align_up((struct_bits + 7) // 8, unit_align) * 8

                # Explicit offsets may overlap, so use max() to move the cursor
                end_bit = next_free + bitlen
                if next_free >= struct_bits:
                    struct_bits = max(struct_bits, next_free) + unit_bits

                unfilled = struct_bits - end_bit

                # Storage-unit offset and bit start. For normal bitfields the
                # container is the aligned declared-type unit (the CPU can load
                # the full int/long there); `start` is relative to that unit and
                # may be >= 8. For packed/APCS bitfields only the byte holding
                # the first bit is meaningful.
                if len(field) == 4:
                    container_bit = next_free
                    bitstart = 0
                else:
                    container_bit = struct_bits - unit_bits
                    bitstart = next_free - container_bit

                offset = container_bit // 8

                if field[0]:
                    # Named bitfield
                    offsets[field[0]] = offset
                    bitfields[field[0]] = BitField(bitstart, bitlen)

                struct_align = max(struct_align, layout.align)
                last_sized_bitfield = True
                last_field_size = layout.size

            else:
                # SysV struct layout
                if bitlen == 0:
                    # Zero-width bitfield ABI rule; see CStruct "Layout dirty hacks".
                    if is_arm and is_darwin:
                        next_free = _align_up(struct_bits - unfilled, 32)
                    else:
                        next_free = _align_up(struct_bits - unfilled, layout.align * 8)

                    struct_bits = next_free
                    unfilled = 0

                    # APCS: raise only final alignment, not member alignment.
                    if is_arm and is_darwin:
                        struct_align = 4
                        acps_zero = True
                    elif is_arm or (is_aarch64 and not is_darwin):
                        # AAPCS, except Apple arm64; see CStruct "Layout dirty hacks".
                        struct_align = max(struct_align, layout.align)
                    continue

                # Non-zero-width bitfield ABI rule
                align_bits = layout.align * 8
                next_free = struct_bits - unfilled

                # APCS bitfields are packed; see CStruct "Layout dirty hacks".
                packed_like = cls._packed_ or (is_arm and is_darwin)

                sysv_need_unit = (
                    not packed_like and next_free % align_bits + bitlen > unit_bits
                )

                if len(field) == 4:
                    # c_primitives extension: a 4-tuple pins the bitfield's
                    # storage-unit offset instead of letting the ABI place it.
                    next_free = (field[2] if is64b else field[3]) * 8
                elif sysv_need_unit:
                    # Non-packed bitfields reuse the current aligned unit only
                    # when they fit; otherwise clang starts a new unit. Packed
                    # (and APCS) bitfields continue at the next bit and may cross
                    # the declared type's boundary.
                    next_free = _align_up(next_free, align_bits)

                # Explicit offsets may overlap, so use max() to move the cursor
                end_bit = next_free + bitlen
                struct_bits = max(struct_bits, _align_up(end_bit, 8))

                unfilled = struct_bits - end_bit

                # Storage-unit offset and bit start. For normal bitfields the
                # container is the aligned declared-type unit (the CPU can load
                # the full int/long there); `start` is relative to that unit and
                # may be >= 8. For packed/APCS bitfields only the byte holding
                # the first bit is meaningful.
                if len(field) == 4:
                    container_bit = next_free
                    bitstart = 0
                elif packed_like:
                    container_bit = next_free - next_free % 8
                    bitstart = next_free - container_bit
                else:
                    container_bit = next_free - next_free % align_bits
                    bitstart = next_free - container_bit

                offset = container_bit // 8

                if field[0]:
                    # Named bitfield
                    offsets[field[0]] = offset
                    bitfields[field[0]] = BitField(bitstart, bitlen)
                    # APCS named bitfields do not raise alignment.
                    if not (is_arm and is_darwin):
                        struct_align = max(struct_align, layout.align)
                elif (is_arm or is_aarch64) and not is_darwin:
                    # ARM/AArch64 anonymous bitfield rule;
                    # see CStruct "Layout dirty hacks".
                    struct_align = max(struct_align, layout.align)

            # (out of if-else) bitfield is not composite type
            is_variable = False

        if not offsets:
            # A struct made only of anonymous fields has no addressable member
            raise ValueError('No addressable member in the struct')
        if '_pv_variable' not in cls.__dict__:
            cls._pv_variable = is_variable
        if '_align_' in cls.__dict__:
            align = cls._align_
        elif acps_zero:
            # APCS zero boundary wins over packed; see CStruct "Layout dirty hacks".
            align = 4
        else:
            align = min(struct_align, max_align)
        size = _align_up((struct_bits + 7) // 8, align)
        return Layout(_align_up(size, align), align, offsets, bitfields)

    def __setattr__(self, name: str, value: Any, /) -> None:
        if '_pv_components' not in self.__dict__ or name not in self._pv_components:
            return object.__setattr__(self, name, value)
        rhs = self._pv_components[name]
        typ = rhs._copy_from(value)
        if typ is not None:
            raise ValueError(f"Can't set {_type(self)}.{name} with {_type(typ)}")

    def __getattr__(self, name: str) -> Any:
        """
        Read a member of the struct. The value is whatever the member type resolves
        to on memory, i.e. an ``int``/``float`` for scalars and the composite object
        itself for composite types.
        """
        if '_pv_components' not in self.__dict__ or name not in self._pv_components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
        return self._pv_components[name]._get_self()

    @overload
    def __getitem__(self, key: slice) -> bytes: ...

    @overload
    def __getitem__(self, key: str) -> Any: ...

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            return getattr(self, key)
        return super().__getitem__(key)

    @overload
    def __setitem__(self, key: slice, value: BytesLike) -> None: ...

    @overload
    def __setitem__(self, key: str, value: Any) -> None: ...

    def __setitem__(self, key: Any, value: Any) -> None:
        if isinstance(key, str):
            setattr(self, key, value)
            return None
        return super().__setitem__(key, value)

    def __iter__(self) -> Iterator[str]:
        return iter(self._pv_components)

    def __reversed__(self) -> Iterator[str]:
        return reversed(self._pv_components)

    def __contains__(self, item: str) -> bool:
        return item in self._pv_components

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
        if field_name not in self._pv_components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        return self._pv_offsets[field_name]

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
        if field_name not in self._pv_components:
            raise ValueError(f"'{field_name}' is not exist in '{_type(self)}'")
        return bytes(self._pv_view[: self._pv_offsets[field_name]])

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        step, separator, opening_separator = PwnValue._print_setup[v]
        # use max offset as width
        w = max(len(hex(off)) for off in self._pv_offsets.values()) + 1
        s.write('{')
        s.write(opening_separator)
        indent += step
        for field, value in self._pv_components.items():
            off = self._pv_offsets[field]
            s.write(' ' * indent)
            if v:
                s.write(f'{off:<+#{w}x} {field} = ')
            value._print_to_stream(s, v, indent)
            s.write(',')
            s.write(separator)
        PwnValue._remove_non_verbose_tail(s, v)
        indent -= step
        s.write(' ' * indent)
        s.write('}')


def mk_anonymous_cstruct(
    fields: list[tuple[str, PwnType] | tuple[str, PwnType, int, int]],
    packed: bool = False,
    align: int = 0,
) -> type[CStruct]:
    r"""
    Factory function to generate an anonymous ``CStruct``.

    Arguments:
        fields: The field definitions contained by the struct.
        packed: Is the struct packed.
        align: An optional specified alignment for the struct.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> xchar = mk_anonymous_cstruct([('x', ScalarType.char)], align=4)
        >>> packed_dchar = mk_anonymous_cstruct([
        ...     ('y', ScalarType.char),
        ...     ('z', xchar),
        ... ], packed=True)
        >>> dchar = mk_anonymous_cstruct([
        ...     ('y', ScalarType.char),
        ...     ('z', xchar),
        ... ], packed=False)
        >>> qchar1 = mk_anonymous_cstruct([
        ...     ('u', ScalarType.char),
        ...     ('v', ScalarType.char),
        ...     ('w', packed_dchar)
        ... ])
        >>> qchar2 = mk_anonymous_cstruct([
        ...     ('u', ScalarType.char),
        ...     ('v', ScalarType.char),
        ...     ('w', dchar)
        ... ])
        >>> len(qchar1()), qchar1().offsetof('w'), qchar1().w.offsetof('z')
        (7, 2, 1)
        >>> len(qchar2()), qchar2().offsetof('w'), qchar2().w.offsetof('z')
        (12, 4, 4)
        >>> qchar2()
        {
          +0x0 u = 0x0 '\x00',
          +0x1 v = 0x0 '\x00',
          +0x4 w = {
            +0x0 y = 0x0 '\x00',
            +0x4 z = {
              +0x0 x = 0x0 '\x00',
            },
          },
        }
    """
    members: dict[str, Any] = {'_fields_': fields}
    if packed:
        members['_packed_'] = True
    if align:
        members['_align_'] = align
    return type('AnonymousCStruct', (CStruct,), members)
