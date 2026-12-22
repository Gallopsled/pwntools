r"""
C struct implementation. Please refer to
:class:`~pwnlib.util.c_primitives.c_struct.CStruct` for actual documentation. Some edge
cases are covered by following doctests.

Coverage tests:
    Tests for different ABI behaviors in _calc_layout:

    >>> from pwnlib.util.c_primitives import *
    >>> from pwnlib.context import context
    >>> u8, u16 = ScalarType.u8, ScalarType.u16
    >>> fields = [
    ...     ('tag', u8), ('', u16 @ 0), ('', u16 @ 3),
    ...     ('a', u16 @ 14), ('b', u16 @ 2), ('', ScalarType.u64 @ 0),
    ...     ('c', u8), ('x', u16),
    ... ]
    >>> Packed = mk_anonymous_cstruct(fields, packed=True)
    >>> def layout(T):
    ...     obj = T()
    ...     return len(obj), T._get_layout(obj._pv_ctx).align, obj.offsetof('a'), obj.offsetof('x')
    >>> with context.local(os='linux', arch='aarch64'):
    ...     layout(Packed)
    (16, 8, 2, 9)
    >>> with context.local(os='darwin', arch='arm'):
    ...     layout(Packed)
    (12, 4, 4, 9)
    >>> with context.local(os='darwin', arch='aarch64'):
    ...     layout(Packed)
    (11, 1, 2, 9)
    >>> with context.local(os='windows', arch='amd64'):
    ...     layout(mk_anonymous_cstruct(fields))
    (16, 8, 4, 10)
    >>> with context.local(os='linux', arch='amd64'):
    ...     layout(mk_anonymous_cstruct(fields))
    (12, 2, 4, 10)

    Tests for explicit offsets in _calc_layout:

    >>> Overlay = mk_anonymous_cstruct([
    ...     ('last', u8, 7, 3), ('low', u8 @ 4, 7, 3), ('', u8), ('data', u8 * 0),
    ... ])
    >>> for os, arch in [('linux', 'i386'), ('windows', 'amd64')]:
    ...     with context.local(os=os, arch=arch):
    ...         obj = Overlay(b'0123456789')
    ...         obj.low = 1
    ...         print(obj.offsetof('low'), hex(obj.last), repr(bytes(obj.data)))
    3 0x31 b'56789'
    7 0x31 b'9'

    Tests for __init__, _calc_layout, offsetof and struntil:

    >>> CStruct()
    Traceback (most recent call last):
    ...
    NotImplementedError: CStruct subclass must define _fields_
    >>> mk_anonymous_cstruct(fields, packed=True, align=2)()
    Traceback (most recent call last):
    ...
    AttributeError: AnonymousCStruct can't be packed with alignment=2
    >>> mk_anonymous_cstruct([('', u8)])()
    Traceback (most recent call last):
    ...
    ValueError: No addressable member in the struct
    >>> mk_anonymous_cstruct([('x', None)])()
    Traceback (most recent call last):
    ...
    TypeError: Invalid field descriptor: ('x', None)
    >>> mk_anonymous_cstruct([('x', ScalarType.float @ 1)])()
    Traceback (most recent call last):
    ...
    ValueError: Only integer type supports bitfield
    >>> mk_anonymous_cstruct([('x', u8 @ 9)])()
    Traceback (most recent call last):
    ...
    ValueError: Field 'x' takes bits more than it can hold (9 bits)
    >>> mk_anonymous_cstruct([('x', u8 @ -1)])()
    Traceback (most recent call last):
    ...
    ValueError: Field 'x' takes bits more than it can hold (-1 bits)
    >>> mk_anonymous_cstruct([('x', u8 @ 0)])()
    Traceback (most recent call last):
    ...
    ValueError: Only anonymous field ('') with bitlen == 0 is allowed to place a new field
    >>> obj.last = 1.0
    Traceback (most recent call last):
    ...
    ValueError: Can't set AnonymousCStruct.last with float
    >>> obj.missing
    Traceback (most recent call last):
    ...
    AttributeError: 'AnonymousCStruct' object has no attribute 'missing'
    >>> obj.missing = 1
    Traceback (most recent call last):
    ...
    AttributeError: 'AnonymousCStruct' object has no attribute 'missing'
    >>> obj.offsetof('')
    Traceback (most recent call last):
    ...
    ValueError: '' is not exist in 'AnonymousCStruct'
    >>> obj.struntil('')
    Traceback (most recent call last):
    ...
    ValueError: '' is not exist in 'AnonymousCStruct'
"""

from collections.abc import Iterator
from io import TextIOBase
from typing import Any, TypeAlias, overload

from pwnlib.context import context
from pwnlib.util.c_primitives.c_array import CArray
from pwnlib.util.c_primitives.c_base import PwnValue
from pwnlib.util.c_primitives.c_composite import CompositeType
from pwnlib.util.c_primitives.c_enum import CEnum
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

BitFieldType: TypeAlias = PwnType | tuple[PwnType, int]


class CStruct(CompositeType):
    r"""
    Base type of C structure. A structure can be accessed like member, or ``dict``.
    E.g., to access flags in a FILE struct instance one can write ``file._flags`` or
    ``file['_flags']``. To get bytes representation of flags, write ``file[:4]``.
    See examples below.

    .. tip::
        Bitfields are supported in field definitions, though it's a bit different from
        :mod:`~ctypes`. Only integers are allowed to define bitfields, including
        :class:`~pwnlib.util.c_primitives.c_scalar.CInt`,
        :class:`~pwnlib.util.c_primitives.c_enum.CEnum`,
        :class:`~pwnlib.util.c_primitives.c_enum.CFlag` and their subclasses. The basic
        form to specify how many bits a field takes is replace ``type`` with a tuple
        (``(type, bitlen)``). We support another form via the syntactic sugar we
        implemented: ``type @ bitlen``. See examples below.

    .. note::
        When constructing packed bitfield on sysv platform, since bits are aggressively
        compressed, their container type may differ when creating instance, leading to
        unexpected output. These bitfields crossing their declared type's storage units
        will be initialized as an unaligned type
        (:data:`~pwnlib.util.c_primitives.c_scalar.UNALIGNED_TYPES`), discarding some
        customized attributes, e.g., ``_print_to_stream``.

    Layout dirty hacks:
        :meth:`~pwnlib.util.c_primitives.c_struct.CStruct._calc_layout` is ported from
        clang's ``ItaniumRecordLayoutBuilder`` and ``MicrosoftRecordLayoutBuilder``,
        some ABIs have several odd rules.

        System V / Itanium (the default for Linux and most Unix):
          * A bitfield starts at the next free bit. It reuses the tail of the
            current aligned storage unit when it fits; otherwise a new unit is
            started at the next aligned boundary.
          * ``BitField.start`` is relative to that storage unit and can be
            greater than 7. This is by design so that the bitfield can be
            fitted in the specified scalar type.
          * Named bitfields raise the struct alignment. Anonymous non-zero
            bitfields do not on x86, but **do on ARM/AArch64 Linux**.
          * Zero-width bitfields move the next member to their declared type's
            boundary. On x86 this does not raise the struct alignment; **on
            ARM/AArch64 Linux it does**, even in a packed struct.
          * ``packed`` bitfields are **byte-addressed**: they may cross the declared
            type's storage unit, and their view span may differ from
            ``sizeof(type)``.

        Microsoft / MSVC (Windows, including ARM and ARM64):
          * Every non-zero bitfield allocates a whole storage unit of its
            declared type. It only shares with the immediately preceding
            non-zero bitfield when the declared type size is equal and the
            value fits in the remaining bits.
          * Different declared type sizes never share a unit. A non-bitfield
            field always ends the current bitfield run.
          * A new unit starts at the current ``Size`` rounded up to
            ``min(type_alignment, pack)``. ``BitField.start`` is relative to
            that unit and can be >= 8.
          * A zero-width bitfield is **ignored** unless it immediately follows a
            non-zero bitfield. When effective, it rounds ``Size`` to the zero
            field's declared type alignment (capped by pack), contributes that
            alignment to the struct, and ends the current unit.
          * Anonymous non-zero bitfields behave exactly like named ones,
            including alignment.
          * ``packed`` / ``#pragma pack(1)`` only lowers the alignment of the
            unit; the unit is still a full declared type, and bitfields never
            cross it.

        Apple ARM quirks:
          * armv7 Darwin uses APCS-GNU. Non-zero bitfields are packed (no
            type alignment) and may cross storage units. A zero-width
            bitfield uses a fixed 32-bit boundary, and raises struct alignment
            to 4 even in a packed struct.
          * arm64 Darwin disables zero-length bitfield alignment. Anonymous
            and zero-width fields do not raise struct alignment; a zero-width
            field still moves the next member to the declared type boundary.

        c_primitives extensions:
          * A 4-tuple in ``_fields_`` pins an offset. It is used for
            overlapped/manual layouts to cover weird cases.
          * ``_packed_`` means ``pack(1)``. ``#pragma pack(n)`` for n > 1 is not
            modelled yet. File an issue if you DO need it.
          * Empty structs and structs with only anonymous members are currently
            rejected because it's basically meaningless.

        refs:
          * Itanium ``LayoutBitField``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L1535
          * Microsoft ``getAdjustedElementInfo`` (pack/alignment):
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L2695
          * Microsoft ``layoutField``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L2968
          * Microsoft ``layoutBitField``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L3025
          * Microsoft ``layoutZeroWidthBitField``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L3075
          * Microsoft ``finalizeLayout``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L3224
          * ARM AAPCS ``setABIAAPCS``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/ARM.cpp#L24
          * ARM APCS ``setABIAPCS``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/ARM.cpp#L72
          * ARM Mach-O selects ``apcs-gnu``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/ARM.cpp#L305
          * ARM ``UseZeroLengthBitfieldAlignment``:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/ARM.cpp#L356
          * Darwin AArch64 target:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/AArch64.cpp#L1778
          * Darwin AArch64 disables zero-length alignment:
            https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/Basic/Targets/AArch64.cpp#L1791

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Examples:
        >>> from pwnlib.util.c_primitives import *
        >>> from pwnlib.context import context
        >>> class Note(CStruct):
        ...     _fields_ = [
        ...         ('buf', ScalarType.void_p),
        ...         ('size', ScalarType.size_t),
        ...     ]
        ...     # recommends adding type hints to enable LSP auto completion
        ...     buf: int
        ...     size: int
        ...
        >>> note = Note()
        >>> note.buf = 0x578e2010
        >>> note['size'] = b'\x20'
        >>> note
        {
          +0x0 buf = 0x578e2010,
          +0x4 size = 0x20,
        }
        >>> print(note)
        {0x578e2010, 0x20}
        >>> note['buf']
        1468932112
        >>> note.size
        32
        >>> note[2:4]
        b'\x8eW'
        >>> note[4:6] = b'\x00\x40'
        >>> note.offsetof('size')
        4
        >>> note.struntil('size')
        b'\x10 \x8eW'
        >>> bytes(note)
        b'\x10 \x8eW\x00@\x00\x00'

        Struct is iterable like a ``dict``.

        >>> list(note)
        ['buf', 'size']
        >>> list(reversed(note))
        ['size', 'buf']
        >>> 'buf' in note
        True

        Bitfields are supported in struct. The container type and bits should be
        wrapped in a tuple.

        >>> class compact(CStruct):
        ...     _fields_ = [
        ...         ('a', ScalarType.int @ 6),
        ...         ('b', ScalarType.int @ 30),
        ...         ('c', ScalarType.int),
        ...         ('', (ScalarType.int, 0)),
        ...         ('d', (ScalarType.int, 16)),
        ...         ('e', (ScalarType.int, 16)),
        ...     ]
        ...
        >>> context.clear(arch='amd64')
        >>> pack = compact()
        >>> pack.a = 35
        >>> pack.b = 1337
        >>> pack.c = 0xdeadbeef
        >>> pack.d = 25565
        >>> pack.e = 65535
        >>> print(pack)
        {-0x1d, 0x539, -0x21524111, 0x63dd, -0x1}
        >>> bytes(pack)
        b'#\x00\x00\x009\x05\x00\x00\xef\xbe\xad\xde\xddc\xff\xff'

        :class:`~pwnlib.util.c_primitives.c_struct.CStruct` is capable of crossing
        architectures. Architecture is pinned when constructing the instance.

        >>> class sock_filter(CStruct):
        ...     _fields_ = [
        ...         ('code', ScalarType.u16),
        ...         ('jt', ScalarType.u8),
        ...         ('jf', ScalarType.u8),
        ...         ('k', ScalarType.u32),
        ...     ]
        ...
        >>> class bpf_insn(CStruct):
        ...     _fields_ = [
        ...         ('code', ScalarType.u8),
        ...         ('dst_reg', (ScalarType.u8, 4)),
        ...         ('src_reg', (ScalarType.u8, 4)),
        ...         ('off', ScalarType.i16),
        ...         ('imm', ScalarType.i32),
        ...     ]
        ...
        >>> context.clear(arch='amd64')
        >>> amd64_filter = sock_filter(b'\x15\x00\x04\x00\xac\x00\x00\x40')
        >>> amd64_insn = bpf_insn(b'\xb4\x02\x00\x00\x21\x43\x65\x87')
        >>> context.clear(arch='mips', endian='big')
        >>> mips_filter = sock_filter(b'\x00\x15\x04\x00\x40\x00\x00\xac')
        >>> mips_insn = bpf_insn(b'\xb4\x20\x00\x00\x87\x65\x43\x21')
        >>> context.clear()
        >>> all(mips_filter[field] == amd64_filter[field] for field in amd64_filter)
        True
        >>> all(mips_insn[field] == amd64_insn[field] for field in amd64_insn)
        True

        Though we try to emulate compiler behaviors correctly, some details may still
        be wrong, you can add both 32-bit offset and 64-bit offset to field descriptor
        to force field offsets. User can implement overlapped field with this method.
        Down below ``flag`` is overlapped with ``size``.

        >>> context.clear(arch='amd64')
        >>> class CString(CStruct):
        ...     _fields_ = [
        ...         ('size', ScalarType.uint),
        ...         ('flag', ScalarType.char, 3, 3),
        ...         ('string', ScalarType.void_p),
        ...     ]
        ...     size: int
        ...     flag: int
        ...     string: int
        ...
        >>> cstr = CString()
        >>> cstr.size = 0x12345678
        >>> cstr.flag  # the byte at offset 3
        18
        >>> cstr.string = 0x7f9843040440
        >>> cstr
        {
          +0x0 size = 0x12345678,
          +0x3 flag = 0x12 '\x12',
          +0x8 string = 0x7f9843040440,
        }
        >>> context.clear()
    """

    _fields_: list[tuple[str, BitFieldType] | tuple[str, BitFieldType, int, int]]
    """
    A ``list`` of struct members. If the struct is not packed, and you would like to
    calculate offsets automatically, then fill out members with 2-element tuples,
    member name and the member type.

    If :class:`~pwnlib.util.c_primitives.c_struct.CStruct` can not generate correct
    layout, you can also fill out all members with 4-element tuples, member name,
    member type, offset for 64-bit targets and offset for 32-bit targets. This feature
    can also be used to implement overlapped fields.

    To support bitfield in C, the second element, member type, can be a tuple
    consisting of a :class:`~pwnlib.util.c_primitives.c_scalar.ScalarType` and an
    ``int`` to indicate how many bits the member takes. For instance,
    ``(ScalarType.int, 24)``. To express a bitfield, ``@`` may be used to simplify
    code. The instance above is equivalent to ``ScalarType.int @ 24``.

    .. note::
        Bitfield size is inconsistent with compilers, e.g. ``int : 24``, which should
        take only 3 bytes, is calculated as 4 bytes here. To emulate correct layout,
        you may specify the element after bitfield explicitly. And writing bytes to
        bitfield always fills the whole number container, instead of the bits that
        bitfields holds.

    Please refer to :class:`~pwnlib.util.c_primitives.c_struct.CStruct` for examples.

    .. important::
        Child class must fill this field.
    """
    _pv_variable: bool
    """
    For :class:`~pwnlib.util.c_primitives.c_struct.CStruct`, **variable** means the
    trailing field is variable. For variable struct, the actual length is determined by
    the size of ``view``. If the internal field is variable, the field can access the
    view of :class:`~pwnlib.util.c_primitives.c_struct.CStruct` starting from its
    offset. This variable is injected when running
    :meth:`~pwnlib.util.c_primitives.c_struct.CStruct._calc_layout` first time.
    """
    _pv_components: dict[str, PwnValue]  # dict is ordered by insertion from py3.7
    _pv_offsets: dict[str, int]
    _pv_initialized: bool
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
        self.__dict__['_pv_initialized'] = False
        # _align_ is non-inheritable; see PwnValue._align_.
        if self._packed_ and '_align_' in type(self).__dict__ and self._align_ != 1:
            raise AttributeError(
                f"{_type(self)} can't be packed with alignment={self._align_}",
            )
        super().__init__(view, ctx)

        layout = type(self)._get_layout(self._pv_ctx)
        self._pv_offsets = layout.offsets
        self._pv_components = {}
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
                assert issubclass(field_type, (CInt, CEnum))
                bfsz = (bitfield.start + bitfield.length + 7) // 8
                if off + size > self._pv_len or bfsz > size:
                    # SysV bitfields may need fewer bytes than sizeof(type),
                    # or may cross it. See CStruct "Layout dirty hacks"
                    # and UNALIGNED_TYPES.
                    view = self._pv_view[off : off + bfsz]
                    value = UNALIGNED_TYPES[bfsz](view, self._pv_ctx, bitfield)
                else:
                    value = field_type(view, self._pv_ctx, bitfield)
            else:
                value = field_type(view, self._pv_ctx)
            self._pv_components[name] = value
        self.__dict__['_pv_initialized'] = True

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        size = 0
        struct_align = 1
        offsets: dict[str, int] = {}
        bitfields: dict[str, BitField] = {}

        # `struct_bits` is the size of current struct in bits. A bitfield
        # may share the tail of the current storage unit.
        struct_bits = 0
        # Under MSVC `unfilled` is the remaining bit count in a whole
        # declared-type unit; under SysV it is the gap to the next byte.
        unfilled = 0

        # See CStruct "Layout dirty hacks" for different ABI quirks on
        # these platforms.
        is_arm = ctx.arch in ('arm', 'thumb')
        is_aarch64 = ctx.arch == 'aarch64'
        is_darwin = ctx.os == 'darwin'
        is_windows = ctx.os == 'windows'
        # APCS (armv7 Darwin) zero-width marker. That ABI raises the final
        # struct alignment to 4 even in a packed struct, but does not change
        # the alignment of later members.
        acps_zero = False
        # AAPCS zero-width fields impose a minimum struct alignment even
        # under pack(1), without changing the alignment of later members.
        aapcs_zero = 1

        last_sized_bitfield = False
        last_field_size = 0
        is_variable = False
        # MaxFieldAlignment: `_packed_` is pack(1); 0x100000 means no limit.
        # Arbitrary #pragma pack(n) is not modelled yet. MSVC /Zp is 8 on
        # x86/ARM/ARM64 and 16 on x64, but standard C scalars are <= 8-byte
        # aligned, so the default does not affect the types implemented here.
        max_align = 1 if cls._packed_ else 0x100000
        # Only the explicit 4-tuple offset extension needs this
        is64b = ctx.bits == 64
        for field in cls._fields_:
            field_desc = field[1]
            ################################
            # Regular field (not bitfield) #
            ################################
            if isinstance(field_desc, type):
                field_type = field_desc
                bitstart = 0
                layout = field_type._get_layout(ctx)
                # Internal alignment: for packed struct, alignment is decreased to 1
                # to compress spaces in the struct.
                int_align = min(layout.align, max_align)
                if len(field) == 4:
                    # c_primitives extension. Explicit fields may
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

            ############
            # Bitfield #
            ############
            bitlen = field_desc[1]
            field_type = field_desc[0]
            layout = field_type._get_layout(ctx)
            int_align = min(layout.align, max_align)
            unit_bits = layout.size * 8
            # fmt: off
            if not issubclass(field_type, (CInt, CEnum)):
                raise ValueError('Only integer type supports bitfield')
            if bitlen > unit_bits or bitlen < 0:
                raise ValueError(f"Field '{field[0]}' takes bits "
                                 f"more than it can hold ({bitlen} bits)")
            if bitlen == 0 and field[0]:
                raise ValueError("Only anonymous field ('') with bitlen == 0 "
                                 "is allowed to place a new field")
            # fmt: on

            if is_windows:
                # MicrosoftRecordLayoutBuilder::layoutBitField():
                # https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L3025
                if bitlen == 0:
                    # Microsoft layoutZeroWidthBitField(): zero width
                    # only takes effect after a non-zero bitfield. It rounds
                    # Size to the zero field's declared type alignment and
                    # contributes that alignment to the struct.
                    if not last_sized_bitfield:
                        continue
                    last_sized_bitfield = False

                    unit_align = min(layout.align, max_align)
                    next_free = _align_up((struct_bits + 7) // 8, unit_align) * 8

                    struct_bits = next_free
                    unfilled = 0

                    struct_align = max(struct_align, layout.align)
                    continue

                # Non-zero-width bitfield. Share only with the immediately
                # preceding non-zero bitfield when the declared type size is
                # equal and the value fits in the remaining bits.
                align_bits = layout.align * 8
                next_free = struct_bits - unfilled

                msvc_need_unit = (
                    not last_sized_bitfield
                    or layout.size != last_field_size
                    or bitlen > unfilled
                )

                if len(field) == 4:
                    # c_primitives extension
                    next_free = (field[2] if is64b else field[3]) * 8
                elif msvc_need_unit:
                    # A new unit starts at Size, aligned by min(type alignment, pack).
                    unit_align = min(layout.align, max_align)
                    next_free = _align_up((struct_bits + 7) // 8, unit_align) * 8

                # Explicit offsets may overlap, so use max() to move the cursor.
                end_bit = next_free + bitlen
                if next_free >= struct_bits:
                    struct_bits = max(struct_bits, next_free) + unit_bits

                unfilled = struct_bits - end_bit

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

                # Anonymous bitfields behave exactly like named ones here:
                # both raise struct alignment.
                struct_align = max(struct_align, layout.align)
                last_sized_bitfield = True
                last_field_size = layout.size

            else:
                # ItaniumRecordLayoutBuilder::LayoutBitField():
                # https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/clang/lib/AST/RecordLayoutBuilder.cpp#L1535
                # SysV uses the next free bit and opens a new aligned unit only
                # when the value does not fit.
                if bitlen == 0:
                    # Zero-width: move to the declared type boundary. x86
                    # does not raise struct alignment; ARM/AArch64 Linux does.
                    # Apple armv7 APCS (APCS-GNU) uses a fixed 32-bit boundary.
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
                        aapcs_zero = max(aapcs_zero, layout.align)
                    continue

                # Non-zero-width bitfield ABI rule
                align_bits = layout.align * 8
                next_free = struct_bits - unfilled

                # GCC packed and Apple armv7 APCS share the "byte-addressed,
                # may cross the declared unit" behavior.
                packed_like = cls._packed_ or (is_arm and is_darwin)

                sysv_need_unit = (
                    not packed_like and next_free % align_bits + bitlen > unit_bits
                )

                if len(field) == 4:
                    # c_primitives extension
                    next_free = (field[2] if is64b else field[3]) * 8
                elif sysv_need_unit:
                    # Non-packed bitfields reuse the current aligned unit only
                    # when they fit; otherwise clang starts a new unit at the
                    # next aligned bit boundary.
                    # Packed/APCS bitfields continue at the next bit and may
                    # cross the declared type's boundary.
                    next_free = _align_up(next_free, align_bits)

                # Explicit offsets may overlap, so use max() to move the cursor
                end_bit = next_free + bitlen
                struct_bits = max(struct_bits, _align_up(end_bit, 8))

                unfilled = struct_bits - end_bit

                # Normal SysV: the container is the aligned declared-type unit
                # (the CPU can load the full int/long there); `start` can be
                # >= 8.
                # Packed/APCS: `start` is relative to the byte it actually starts.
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
                    # x86 anonymous bitfields do not raise alignment; ARM and
                    # AArch64 Linux do. Apple arm64 disables zero-length
                    # alignment, so it skips this as well.
                    struct_align = max(struct_align, layout.align)

            # (out of if-else) bitfield is not composite type
            is_variable = False

        if not offsets:
            # A struct made only of anonymous fields is meaningless
            raise ValueError('No addressable member in the struct')
        if '_pv_variable' not in cls.__dict__:
            cls._pv_variable = is_variable
        if '_align_' in cls.__dict__:
            align = cls._align_
        elif acps_zero:
            # APCS zero boundary wins over packed, but only for struct
            # alignment; member placement was already done above.
            align = 4
        else:
            # Apply the packing cap first because AAPCS zero-width bitfields
            # elevate the minimum struct alignment even when packed.
            align = max(aapcs_zero, min(struct_align, max_align))
        size = _align_up((struct_bits + 7) // 8, align)
        return Layout(_align_up(size, align), align, offsets, bitfields)

    def __setattr__(self, name: str, value: Any, /) -> None:
        if not self._pv_initialized or name in self.__dict__:
            return object.__setattr__(self, name, value)
        if name not in self._pv_components:
            raise AttributeError(f"'{_type(self)}' object has no attribute '{name}'")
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
    fields: list[tuple[str, BitFieldType] | tuple[str, BitFieldType, int, int]],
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
        >>> Point = mk_anonymous_cstruct([('x', ScalarType.int), ('y', ScalarType.int)])
        >>> Point()
        {
          +0x0 x = 0x0,
          +0x4 y = 0x0,
        }
        >>> packed = mk_anonymous_cstruct([('x', ScalarType.int), ('y', ScalarType.int)], packed=True)
        >>> len(packed())
        8
        >>> len(mk_anonymous_cstruct([('x', ScalarType.int)], align=8)())
        8
    """
    members: dict[str, Any] = {'_fields_': fields}
    if packed:
        members['_packed_'] = True
    if align:
        members['_align_'] = align
    return type('AnonymousCStruct', (CStruct,), members)
