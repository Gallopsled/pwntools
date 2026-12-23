r"""
Module for packing and unpacking integers.

Simplifies access to the standard ``struct.pack`` and ``struct.unpack``
functions, and also adds support for packing/unpacking arbitrary-width
integers.

The packers are all context-aware for ``endian`` and ``signed`` arguments,
though they can be overridden in the parameters.

Examples:

    >>> p8(0)
    b'\x00'
    >>> p32(0xdeadbeef)
    b'\xef\xbe\xad\xde'
    >>> p32(0xdeadbeef, endian='big')
    b'\xde\xad\xbe\xef'
    >>> with context.local(endian='big'): p32(0xdeadbeef)
    b'\xde\xad\xbe\xef'

    Make a frozen packer, which does not change with context.

    >>> p=make_packer('all')
    >>> p(0xff)
    b'\xff'
    >>> p(0x1ff)
    b'\xff\x01'
    >>> with context.local(endian='big'): print(repr(p(0x1ff)))
    b'\xff\x01'
"""
import io
import struct
import sys
from typing import Any, Callable, Literal, Sequence, overload
import warnings

from pwnlib.context import LocalNoarchContext
from pwnlib.context import context
from pwnlib.internal.typing import ASCIIStr, BytesLike
from pwnlib.log import getLogger

from pwnlib.util import iters

log = getLogger(__name__)

def pack(number: int, word_size: Literal["all"] | int | None = None, endianness: str | None = None, sign: bool | None = None, **kwargs: Any) -> bytes:
    r"""pack(number, word_size = None, endianness = None, sign = None, **kwargs) -> bytes

    Packs arbitrary-sized integer.

    Word-size, endianness and signedness is done according to context.

    `word_size` can be any positive number or the string "all". Choosing the
    string "all" will output a string long enough to contain all the significant
    bits and thus be decodable by :func:`unpack`.

    `word_size` can be any positive number. The output will contain word_size/8
    rounded up number of bytes. If word_size is not a multiple of 8, it will be
    padded with zeroes up to a byte boundary.

    Arguments:
        number (int): Number to convert
        word_size (int): Word size of the converted integer or the string 'all' (in bits).
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer (False/True)
        kwargs: Anything that can be passed to context.local

    Returns:
        The packed number as a bytestring.

    Examples:

        >>> pack(0x414243, 24, 'big', True)
        b'ABC'
        >>> pack(0x414243, 24, 'little', True)
        b'CBA'
        >>> pack(0x814243, 24, 'big', False)
        b'\x81BC'
        >>> pack(0x814243, 24, 'big', True)
        Traceback (most recent call last):
           ...
        ValueError: pack(): number does not fit within word_size
        >>> pack(0x814243, 25, 'big', True)
        b'\x00\x81BC'
        >>> pack(-1, 'all', 'little', True)
        b'\xff'
        >>> pack(-256, 'all', 'big', True)
        b'\xff\x00'
        >>> pack(0x0102030405, 'all', 'little', True)
        b'\x05\x04\x03\x02\x01'
        >>> pack(-1)
        b'\xff\xff\xff\xff'
        >>> pack(0x80000000, 'all', 'big', True)
        b'\x00\x80\x00\x00\x00'
"""
    if sign is None and number < 0:
        sign = True

    if word_size != 'all':
        kwargs.setdefault('word_size', word_size)

    kwargs.setdefault('endianness', endianness)
    kwargs.setdefault('sign', sign)

    with context.local(**kwargs):
        # Lookup in context if not found
        word_size  = 'all' if word_size == 'all' else context.word_size
        endianness = context.endianness
        sign       = context.sign

        if not isinstance(number, int):
            raise ValueError("pack(): number must be of type int (got %r)" % type(number))

        if not isinstance(sign, bool):
            raise ValueError("pack(): sign must be either True or False (got %r)" % sign)

        if endianness not in ['little', 'big']:
            raise ValueError("pack(): endianness must be either 'little' or 'big' (got %r)" % endianness)

        # Verify that word_size make sense
        if word_size == 'all':
            if number == 0:
                word_size = 8
            elif number > 0:
                if sign:
                    word_size = (number.bit_length() | 7) + 1
                else:
                    word_size = ((number.bit_length() - 1) | 7) + 1
            else:
                if not sign:
                    raise ValueError("pack(): number does not fit within word_size")
                word_size = ((number + 1).bit_length() | 7) + 1
        elif not isinstance(word_size, int) or word_size <= 0:
            raise ValueError("pack(): word_size must be a positive integer or the string 'all'")

        if sign:
            limit = 1 << (word_size-1)
            if not -limit <= number < limit:
                raise ValueError("pack(): number does not fit within word_size")
        else:
            limit = 1 << word_size
            if not 0 <= number < limit:
                raise ValueError("pack(): number does not fit within word_size [%i, %r, %r]" % (0, number, limit))

        # Normalize number and size now that we have verified them
        # From now on we can treat positive and negative numbers the same
        number = number & ((1 << word_size) - 1)
        byte_size = (word_size + 7) // 8

        out = []

        for _ in range(byte_size):
            out.append(_p8lu(number & 0xff))
            number = number >> 8

        if endianness == 'little':
            return b''.join(out)
        else:
            return b''.join(reversed(out))

@LocalNoarchContext
def unpack(data: BytesLike, word_size: Literal["all"] | int | None = None) -> int:
    r"""unpack(data, word_size = None, *, endianness = None, sign = None, **kwargs) -> int

    Unpacks arbitrary-sized integer.

    Word-size, endianness and signedness is done according to context.

    `word_size` can be any positive number or the string "all". Choosing the
    string "all" is equivalent to ``len(data)*8``.

    If `word_size` is not a multiple of 8, then the bits used for padding
    are discarded.

    Arguments:
        data (bytes): Data to convert
        word_size (int): Word size of the converted integer or the string "all" (in bits).
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer (False/True)
        kwargs: Anything that can be passed to context.local

    Returns:
        The unpacked number.

    Examples:

        >>> hex(unpack(b'\xaa\x55', 16, endian='little', sign=False))
        '0x55aa'
        >>> hex(unpack(b'\xaa\x55', 16, endian='big', sign=False))
        '0xaa55'
        >>> hex(unpack(b'\xaa\x55', 16, endian='big', sign=True))
        '-0x55ab'
        >>> hex(unpack(b'\xaa\x55', 15, endian='big', sign=True))
        '0x2a55'
        >>> hex(unpack(b'\xff\x02\x03', 'all', endian='little', sign=True))
        '0x302ff'
        >>> hex(unpack(b'\xff\x02\x03', 'all', endian='big', sign=True))
        '-0xfdfd'
    """

    # Lookup in context if not found
    word_size  = word_size  or context.word_size
    endianness = context.endianness
    sign       = context.sign
    data = _need_bytes(data, 2)

    # Verify that word_size make sense
    if word_size == 'all':
        word_size = len(data) * 8
    elif not isinstance(word_size, int) or word_size <= 0:
        raise ValueError("unpack(): word_size must be a positive integer or the string 'all'")

    byte_size = (word_size + 7) // 8

    if byte_size != len(data):
        raise ValueError("unpack(): data must have length %d, since word_size was %d" % (byte_size, word_size))

    number = 0

    if endianness == "little":
        data = reversed(data)
    data = bytearray(data)

    for c in data:
        number = (number << 8) + c

    number = number & ((1 << word_size) - 1)

    if not sign:
        return int(number)

    signbit = number & (1 << (word_size-1))
    return int(number - 2*signbit)

@LocalNoarchContext
def unpack_many(data: bytes, word_size: Literal["all"] | int | None = None) -> list[int]:
    r"""unpack_many(data, word_size = None, *, endianness = None, sign = None) -> int list

    Splits `data` into groups of ``word_size//8`` bytes and calls :func:`unpack` on each group.  Returns a list of the results.

    `word_size` must be a multiple of `8` or the string "all".  In the latter case a singleton list will always be returned.

    Args
        number (int): String to convert
        word_size (int): Word size of the converted integers or the string "all" (in bits).
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer (False/True)
        kwargs: Anything that can be passed to context.local

    Returns:
        The unpacked numbers.

    Examples:

        >>> list(map(hex, unpack_many(b'\xaa\x55\xcc\x33', 16, endian='little', sign=False)))
        ['0x55aa', '0x33cc']
        >>> list(map(hex, unpack_many(b'\xaa\x55\xcc\x33', 16, endian='big', sign=False)))
        ['0xaa55', '0xcc33']
        >>> list(map(hex, unpack_many(b'\xaa\x55\xcc\x33', 16, endian='big', sign=True)))
        ['-0x55ab', '-0x33cd']
        >>> list(map(hex, unpack_many(b'\xff\x02\x03', 'all', endian='little', sign=True)))
        ['0x302ff']
        >>> list(map(hex, unpack_many(b'\xff\x02\x03', 'all', endian='big', sign=True)))
        ['-0xfdfd']
    """
    # Lookup in context if None
    word_size  = word_size  or context.word_size

    if word_size == 'all':
        return [unpack(data, word_size)]

    # Currently we only group on byte boundaries
    if word_size % 8 != 0:
        raise ValueError("unpack_many(): word_size must be a multiple of 8")

    out = []
    n = word_size // 8
    for i in range(0, len(data), n):
        out.append(unpack(data[i:i+n], word_size))

    return list(map(int, out))



#
# Make individual packers, e.g. _p8lu
#
def __setup_internal_packers():
    ops   = ['p','u']
    sizes = {8:'b', 16:'h', 32:'i', 40: '', 48: '', 56: '', 64:'q'}
    ends  = ['b','l']
    signs = ['s','u']

    op_verbs         = {'p': 'pack', 'u': 'unpack'}


    def make_single(op: str, size: int, end: str, sign: str) -> tuple[str, Callable[[bytes | bytearray | str, int], int] | Callable[[int, int], bytes]]:
        name = '_%s%s%s%s' % (op, size, end, sign)
        fmt  = sizes[size]

        # Handle non-standard sizes without the struct module.
        if fmt == '':
            endianess = 'big' if end == 'b' else 'little'
            if op == 'u':
                def routine_unpack_irregular(data: bytes | bytearray | str, stacklevel: int = 1) -> int:
                    data = _need_bytes(data, stacklevel)
                    return unpack(data, size, endianness=endianess, sign=sign == 's')
                routine_unpack_irregular.__name__ = routine_unpack_irregular.__qualname__ = name
                return name, routine_unpack_irregular
            else:
                def routine_pack_irregular(data: int, stacklevel: int | None = None) -> bytes:
                    return pack(data, size, endianness=endianess, sign=sign == 's')
                routine_pack_irregular.__name__ = routine_pack_irregular.__qualname__ = name
                return name, routine_pack_irregular

        end = '>' if end == 'b' else '<'

        if sign == 'u':
            fmt = fmt.upper()
        fmt = end+fmt

        struct_op = getattr(struct.Struct(fmt), op_verbs[op])
        if op == 'u':
            def routine_unpack(data: ASCIIStr, stacklevel: int = 1) -> int:
                data = _need_bytes(data, stacklevel)
                return struct_op(data)[0]
            routine_unpack.__name__ = routine_unpack.__qualname__ = name
            return name, routine_unpack
        else:
            def routine_pack(data: int, stacklevel: int | None = None) -> bytes:
                return struct_op(data)
            routine_pack.__name__ = routine_pack.__qualname__ = name
            return name, routine_pack

    mod = sys.modules[__name__]
    for op,size,end,sign in iters.product(ops, sizes, ends, signs):
        name, routine = make_single(op,size,end,sign)
        setattr(mod, name, routine)

__setup_internal_packers()

#
# Make normal user-oriented packers, e.g. p8
#
@overload
def _do_packing(op: Literal['p'], size: int, number: int, endianness: str | None = None) -> bytes: ...
@overload
def _do_packing(op: Literal['u'], size: int, number: bytes, endianness: str | None = None) -> int: ...
def _do_packing(op: Literal['p', 'u'], size: int, number: int | bytes, endianness: str | None = None) -> bytes | int:

    name = "%s%s" % (op,size)
    mod = sys.modules[__name__]

    ls = getattr(mod, "_%sls" % (name))
    lu = getattr(mod, "_%slu" % (name))
    bs = getattr(mod, "_%sbs" % (name))
    bu = getattr(mod, "_%sbu" % (name))

    endian = endianness or context.endian
    signed = context.signed
    return {("little", True ):  ls,
            ("little", False):  lu,
            ("big",    True ):  bs,
            ("big",    False):  bu}[endian, signed](number, 3)

@LocalNoarchContext
def p8(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p8(number, endianness, sign, ...) -> bytes

    Packs an 8-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string
    """
    return _do_packing('p', 8, number, endianness)

@LocalNoarchContext
def p16(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p16(number, endianness, sign, ...) -> bytes

    Packs an 16-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p16(0x4142, 'big')
        b'AB'
        >>> p16(0x4142, endianness='big')
        b'AB'
    """
    return _do_packing('p', 16, number, endianness)

@LocalNoarchContext
def p32(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p32(number, endianness, sign, ...) -> bytes

    Packs an 32-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p32(0x41424344, 'big')
        b'ABCD'
        >>> p32(0x41424344, endianness='big')
        b'ABCD'
    """
    return _do_packing('p', 32, number, endianness)

@LocalNoarchContext
def p40(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p40(number, endianness, sign, ...) -> bytes

    Packs an 40-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p40(0x4142434445, 'big')
        b'ABCDE'
        >>> p40(0x4142434445, endianness='big')
        b'ABCDE'
    """
    return _do_packing('p', 40, number, endianness)

@LocalNoarchContext
def p48(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p48(number, endianness, sign, ...) -> bytes

    Packs an 48-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p48(0x414243444546, 'big')
        b'ABCDEF'
        >>> p48(0x414243444546, endianness='big')
        b'ABCDEF'
    """
    return _do_packing('p', 48, number, endianness)

@LocalNoarchContext
def p56(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p56(number, endianness, sign, ...) -> bytes

    Packs an 56-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p56(0x41424344454647, 'big')
        b'ABCDEFG'
        >>> p56(0x41424344454647, endianness='big')
        b'ABCDEFG'
    """
    return _do_packing('p', 56, number, endianness)

@LocalNoarchContext
def p64(number: int, endianness: str | None = None, **kwargs: Any) -> bytes:
    """p64(number, endianness, sign, ...) -> bytes

    Packs an 64-bit integer

    Arguments:
        number (int): Number to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The packed number as a byte string

    Examples:

        >>> p64(0x4142434445464748, 'big')
        b'ABCDEFGH'
        >>> p64(0x4142434445464748, endianness='big')
        b'ABCDEFGH'
    """
    return _do_packing('p', 64, number, endianness)

@LocalNoarchContext
def u8(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u8(data, endianness, sign, ...) -> int

    Unpacks an 8-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 8, data, endianness)

@LocalNoarchContext
def u16(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u16(data, endianness, sign, ...) -> int

    Unpacks an 16-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 16, data, endianness)

@LocalNoarchContext
def u32(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u32(data, endianness, sign, ...) -> int

    Unpacks an 32-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 32, data, endianness)

@LocalNoarchContext
def u40(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u40(data, endianness, sign, ...) -> int

    Unpacks an 40-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 40, data, endianness)

@LocalNoarchContext
def u48(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u48(data, endianness, sign, ...) -> int

    Unpacks an 48-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 48, data, endianness)

@LocalNoarchContext
def u56(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u56(data, endianness, sign, ...) -> int

    Unpacks an 56-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 56, data, endianness)

@LocalNoarchContext
def u64(data: bytes, endianness: str | None = None, **kwargs: Any) -> int:
    """u64(data, endianness, sign, ...) -> int

    Unpacks an 64-bit integer

    Arguments:
        data (bytes): Byte string to convert
        endianness (str): Endianness of the converted integer ("little"/"big")
        sign (str): Signedness of the converted integer ("unsigned"/"signed")
        kwargs (dict): Arguments passed to context.local(), such as
            ``endian`` or ``signed``.

    Returns:
        The unpacked number
    """
    return _do_packing('u', 64, data, endianness)

def make_packer(word_size: Literal["all"] | int | None = None, sign: str | None = None, **kwargs: Any) -> Callable[[int], bytes]:
    r"""make_packer(word_size = None, endianness = None, sign = None) -> number → bytes

    Creates a packer by "freezing" the given arguments.

    Semantically calling ``make_packer(w, e, s)(data)`` is equivalent to calling
    ``pack(data, w, e, s)``. If word_size is one of 8, 16, 32 or 64, it is however
    faster to call this function, since it will then use a specialized version.

    Arguments:
        word_size (int): The word size to be baked into the returned packer or the string all (in bits).
        endianness (str): The endianness to be baked into the returned packer. ("little"/"big")
        sign (str): The signness to be baked into the returned packer. ("unsigned"/"signed")
        kwargs: Additional context flags, for setting by alias (e.g. ``endian=`` rather than index)

    Returns:
        A function, which takes a single argument in the form of a number and returns a string
        of that number in a packed form.

    Examples:

        >>> p = make_packer(32, endian='little', sign='unsigned')
        >>> p
        <function _p32lu at 0x...>
        >>> p(42)
        b'*\x00\x00\x00'
        >>> p(-1)
        Traceback (most recent call last):
            ...
        error: integer out of range for 'I' format code
        >>> make_packer(33, endian='little', sign='unsigned')
        <function ...<lambda> at 0x...>
"""
    with context.local(sign=sign, **kwargs):
        word_size  = word_size or context.word_size
        endianness = context.endianness
        sign       = sign if sign is None else context.sign

        if word_size in [8, 16, 32, 64]:
            packer = {
                (8, 0, 0):  _p8lu,
                (8, 0, 1):  _p8ls,
                (8, 1, 0):  _p8bu,
                (8, 1, 1):  _p8bs,
                (16, 0, 0): _p16lu,
                (16, 0, 1): _p16ls,
                (16, 1, 0): _p16bu,
                (16, 1, 1): _p16bs,
                (32, 0, 0): _p32lu,
                (32, 0, 1): _p32ls,
                (32, 1, 0): _p32bu,
                (32, 1, 1): _p32bs,
                (64, 0, 0): _p64lu,
                (64, 0, 1): _p64ls,
                (64, 1, 0): _p64bu,
                (64, 1, 1): _p64bs,
            }.get((word_size, {'big': 1, 'little': 0}[endianness], sign))

            if packer:
                return packer

        return lambda number: pack(number, word_size, endianness, sign)

@LocalNoarchContext
def make_unpacker(word_size: Literal["all"] | int | None = None, endianness: str | None = None, sign: str | None = None, **kwargs: Any) -> Callable[[bytes], int]:
    """make_unpacker(word_size = None, endianness = None, sign = None,  **kwargs) -> str → number

    Creates an unpacker by "freezing" the given arguments.

    Semantically calling ``make_unpacker(w, e, s)(data)`` is equivalent to calling
    ``unpack(data, w, e, s)``. If word_size is one of 8, 16, 32 or 64, it is however
    faster to call this function, since it will then use a specialized version.

    Arguments:
        word_size (int): The word size to be baked into the returned packer (in bits).
        endianness (str): The endianness to be baked into the returned packer. ("little"/"big")
        sign (str): The signness to be baked into the returned packer. ("unsigned"/"signed")
        kwargs: Additional context flags, for setting by alias (e.g. ``endian=`` rather than index)

    Returns:
        A function, which takes a single argument in the form of a bytestring and returns a number
        of that bytestring in an unpacked form.

    Examples:

        >>> u = make_unpacker(32, endian='little', sign='unsigned')
        >>> u
        <function _u32lu at 0x...>
        >>> hex(u(b'/bin'))
        '0x6e69622f'
        >>> u(b'abcde')
        Traceback (most recent call last):
            ...
        error: unpack requires a string argument of length 4
        >>> make_unpacker(33, endian='little', sign='unsigned')
        <function ...<lambda> at 0x...>
"""
    word_size  = word_size or context.word_size
    endianness = context.endianness
    sign       = context.sign

    if word_size in [8, 16, 32, 64]:
        endianness = 1 if endianness == 'big'    else 0

        return {
            (8, 0, 0):  _u8lu,
            (8, 0, 1):  _u8ls,
            (8, 1, 0):  _u8bu,
            (8, 1, 1):  _u8bs,
            (16, 0, 0): _u16lu,
            (16, 0, 1): _u16ls,
            (16, 1, 0): _u16bu,
            (16, 1, 1): _u16bs,
            (32, 0, 0): _u32lu,
            (32, 0, 1): _u32ls,
            (32, 1, 0): _u32bu,
            (32, 1, 1): _u32bs,
            (64, 0, 0): _u64lu,
            (64, 0, 1): _u64ls,
            (64, 1, 0): _u64bu,
            (64, 1, 1): _u64bs,
        }[word_size, endianness, sign]
    else:
        return lambda number: unpack(number, word_size, endianness, sign)


def _filler_pad(filler, count: int) -> bytes:
    """Pull `count` bytes from `filler` and pack them like repeated ``p8()`` calls.

    The default filler yields plain ints in ``range(256)``, which can be packed
    in bulk with ``bytes()``, avoiding one ``p8()`` call (and its context setup)
    per byte.  Any other element, or a signed context where ``p8()`` uses a
    different range, falls back to packing one byte at a time, so the result and
    the raised exceptions are unchanged.
    """
    if count <= 0:
        return b''
    vals = [next(filler) for _ in range(count)]
    if not context.signed and all(type(v) is int and 0 <= v <= 255 for v in vals):
        return bytes(vals)
    return b''.join(p8(v) for v in vals)


def _fit(pieces, preprocessor, packer, filler, stacklevel: int = 1):

    # Pulls bytes from `filler` and adds them to `pad` until it ends in `key`.
    # Returns the index of `key` in `pad`.
    pad = bytearray()
    def fill(key: bytes | bytearray) -> int:
        key = bytearray(key)
        offset = pad.find(key)
        while offset == -1:
            pad.append(next(filler))
            offset = pad.find(key, -len(key))
        return offset

    # Key conversion:
    # - convert str/unicode keys to offsets
    # - convert large int (no null-bytes in a machine word) keys to offsets
    pieces_ = dict()
    large_key = 2**(context.word_size-8)
    for k, v in pieces.items():
        if isinstance(k, int):
            if k >= large_key:
                k = fill(pack(k))
        elif isinstance(k, (str, bytearray, bytes)):
            k = fill(_need_bytes(k, stacklevel, 0x80))
        else:
            raise TypeError("flat(): offset must be of type int or str, but got '%s'" % type(k))
        if k in pieces_:
            raise ValueError("flag(): multiple values at offset %d" % k)
        pieces_[k] = v
    pieces = pieces_

    # We must "roll back" `filler` so each recursive call to `_flat` gets it in
    # the right position
    filler = iters.chain(pad, filler)

    # Build output
    out = b''

    # Negative indices need to be removed and then re-submitted
    negative = {k:v for k,v in pieces.items() if isinstance(k, int) and k<0}

    for k in negative:
        del pieces[k]

    # Positive output
    for k, v in sorted(pieces.items()):
        if k < len(out):
            raise ValueError("flat(): data at offset %d overlaps with previous data which ends at offset %d" % (k, len(out)))

        # Fill up to offset
        if len(out) < k:
            out += _filler_pad(filler, k - len(out))

        # Recursively flatten data
        out += _flat([v], preprocessor, packer, filler, stacklevel + 1)

    # Now do negative indices
    out_negative = b''
    if negative:
        most_negative = min(negative.keys())
        for k, v in sorted(negative.items()):
            k += -most_negative

            if k < len(out_negative):
                raise ValueError("flat(): data at offset %d overlaps with previous data which ends at offset %d" % (k, len(out)))

            # Fill up to offset
            if len(out_negative) < k:
                out_negative += _filler_pad(filler, k - len(out_negative))

            # Recursively flatten data
            out_negative += _flat([v], preprocessor, packer, filler, stacklevel + 1)

    return filler, out_negative + out

def _flat(args, preprocessor, packer, filler, stacklevel: int = 1) -> bytes:
    out = []
    for arg in args:

        if not isinstance(arg, (list, tuple, dict)):
            arg_ = preprocessor(arg)
            if arg_ is not None:
                arg = arg_

        if hasattr(arg, '__flat__'):
            val = arg.__flat__()
        elif isinstance(arg, (list, tuple)):
            val = _flat(arg, preprocessor, packer, filler, stacklevel + 1)
        elif isinstance(arg, dict):
            filler, val = _fit(arg, preprocessor, packer, filler, stacklevel + 1)
        elif isinstance(arg, bytes):
            val = arg
        elif isinstance(arg, str):
            val = _need_bytes(arg, stacklevel + 1)
        elif isinstance(arg, int):
            val = packer(arg)
        elif isinstance(arg, bytearray):
            val = bytes(arg)
        else:
            raise ValueError("flat(): Flat does not support values of type %s" % type(arg))

        out.append(val)

        # Advance `filler` for "non-recursive" values
        if not isinstance(arg, (list, tuple, dict)):
            for _ in range(len(val)):
                next(filler)

    return b''.join(out)

@LocalNoarchContext
def flat(*args: Any, **kwargs: Any) -> bytes:
    r"""flat(\*args, preprocessor = None, length = None, filler = de_bruijn(),
     word_size = None, endianness = None, sign = None) -> bytes

    Flattens the arguments into a string.

    This function takes an arbitrary number of arbitrarily nested lists, tuples
    and dictionaries.  It will then find every string and number inside those
    and flatten them out.  Strings are inserted directly while numbers are
    packed using the :func:`pack` function.  Unicode strings are UTF-8 encoded.

    Dictionary keys give offsets at which to place the corresponding values
    (which are recursively flattened).  Offsets are relative to where the
    flattened dictionary occurs in the output (i.e. ``{0: 'foo'}`` is equivalent
    to ``'foo'``).  Offsets can be integers, unicode strings or regular strings.
    Integer offsets >= ``2**(word_size-8)`` are converted to a string using
    :func:`pack`.  Unicode strings are UTF-8 encoded.  After these conversions
    offsets are either integers or strings.  In the latter case, the offset will
    be the lowest index at which the string occurs in `filler`.  See examples
    below.

    Space between pieces of data is filled out using the iterable `filler`.  The
    `n`'th byte in the output will be byte at index ``n % len(iterable)`` byte
    in `filler` if it has finite length or the byte at index `n` otherwise.

    If `length` is given, the output will be padded with bytes from `filler` to
    be this size.  If the output is longer than `length`, a :py:exc:`ValueError`
    exception is raised.

    The three kwargs `word_size`, `endianness` and `sign` will default to using
    values in :mod:`pwnlib.context` if not specified as an argument.

    Arguments:
      args: Values to flatten
      preprocessor (function): Gets called on every element to optionally
         transform the element before flattening. If :const:`None` is
         returned, then the original value is used.
      length: The length of the output.
      filler: Iterable to use for padding.
      word_size (int): Word size of the converted integer.
      endianness (str): Endianness of the converted integer ("little"/"big").
      sign (str): Signedness of the converted integer (False/True)

    Examples:

        (Test setup, please ignore)

        >>> context.clear()

        Basic usage of :meth:`flat` works similar to the pack() routines.

        >>> flat(4)
        b'\x04\x00\x00\x00'

        :meth:`flat` works with strings, bytes, lists, and dictionaries.

        >>> flat(b'X')
        b'X'
        >>> flat([1,2,3])
        b'\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00'
        >>> flat({4:b'X'})
        b'aaaaX'

        :meth:`.flat` flattens all of the values provided, and allows nested lists
        and dictionaries.

        >>> flat([{4:b'X'}] * 2)
        b'aaaaXaaacX'
        >>> flat([[[[[[[[[1]]]], 2]]]]])
        b'\x01\x00\x00\x00\x02\x00\x00\x00'

        You can also provide additional arguments like endianness, word-size, and
        whether the values are treated as signed or not.

        >>> flat(1, b"test", [[[b"AB"]*2]*3], endianness = 'little', word_size = 16, sign = False)
        b'\x01\x00testABABABABABAB'

        A preprocessor function can be provided in order to modify the values in-flight.
        This example converts increments each value by 1, then converts to a byte string.

        >>> flat([1, [2, 3]], preprocessor = lambda x: str(x+1).encode())
        b'234'

        Using dictionaries is a fast way to get specific values at specific offsets,
        without having to do ``data += "foo"`` repeatedly.

        >>> flat({12: 0x41414141,
        ...       24: b'Hello',
        ...      })
        b'aaaabaaacaaaAAAAeaaafaaaHello'

        Dictionary usage permits directly using values derived from :func:`.cyclic`.
        See :func:`.cyclic`, :func:`pwnlib.context.context.cyclic_alphabet`, and :data:`.context.cyclic_size`
        for more options.

        The cyclic pattern can be provided as either the text or hexadecimal offset.

        >>> flat({ 0x61616162: b'X'})
        b'aaaaX'
        >>> flat({'baaa': b'X'})
        b'aaaaX'

        Fields do not have to be in linear order, and can be freely mixed.
        This also works with cyclic offsets.

        >>> flat({2: b'A', 0:b'B'})
        b'BaA'
        >>> flat({0x61616161: b'x', 0x61616162: b'y'})
        b'xaaay'
        >>> flat({0x61616162: b'y', 0x61616161: b'x'})
        b'xaaay'

        Fields do not have to be in order, and can be freely mixed.

        >>> flat({'caaa': b'XXXX', 16: b'\x41', 20: 0xdeadbeef})
        b'aaaabaaaXXXXdaaaAaaa\xef\xbe\xad\xde'
        >>> flat({ 8: [0x41414141, 0x42424242], 20: b'CCCC'})
        b'aaaabaaaAAAABBBBeaaaCCCC'
        >>> fit({
        ...     0x61616161: b'a',
        ...     1: b'b',
        ...     0x61616161+2: b'c',
        ...     3: b'd',
        ... })
        b'abadbaaac'

        By default, gaps in the data are filled in with the :meth:`.cyclic` pattern.
        You can customize this by providing an iterable or method for the ``filler``
        argument.

        >>> flat({12: b'XXXX'}, filler = b'_', length = 20)
        b'____________XXXX____'
        >>> flat({12: b'XXXX'}, filler = b'AB', length = 20)
        b'ABABABABABABXXXXABAB'

        Nested dictionaries also work as expected.

        >>> flat({4: {0: b'X', 4: b'Y'}})
        b'aaaaXaaaY'
        >>> fit({4: {4: b'XXXX'}})
        b'aaaabaaaXXXX'

        Negative indices are also supported, though this only works for integer
        keys.

        >>> flat({-4: b'x', -1: b'A', 0: b'0', 4: b'y'})
        b'xaaA0aaay'

        Gaps and padding to ``length`` are filled from ``filler``, whatever it
        yields:

        >>> flat({0: b'A', 8: b'B'}, length = 12)
        b'AaaabaaaBaaa'
        >>> fit({0: b'HDR', 10: b'END'}, filler = b'.')
        b'HDR.......END'
        >>> flat(b'Q', filler = [0x41, 0x42], length = 6)
        b'QBABAB'
        >>> flat({3: b'!'}, filler = b'xyz', length = 8)
        b'xyz!yzxy'
        >>> flat({3: b'!'}, filler = bytearray(b'xyz'), length = 8)
        b'xyz!yzxy'
        >>> flat({2: b'!'}, filler = iter(b'pq'), length = 7)
        b'pq!qpqp'
        >>> flat({-6: b'N', -1: b'M', 2: b'P'})
        b'NbaaaMaaP'

        With ``signed = True``, ``p8()`` accepts values from -128 to 127:

        >>> with context.local(signed = True):
        ...     flat(b'A', filler = [-1, 127], length = 5)
        b'A\x7f\xff\x7f\xff'
    """
    # HACK: To avoid circular imports we need to delay the import of `cyclic`
    from pwnlib.util import cyclic

    preprocessor = kwargs.pop('preprocessor', lambda x: None)
    filler       = kwargs.pop('filler', cyclic.de_bruijn())
    length       = kwargs.pop('length', None)
    stacklevel   = kwargs.pop('stacklevel', 0)

    if isinstance(filler, str):
        filler = bytearray(_need_bytes(filler))

    if kwargs != {}:
        raise TypeError("flat() does not support argument %r" % kwargs.popitem()[0])

    filler = iters.cycle(filler)
    out = _flat(args, preprocessor, make_packer(), filler, stacklevel + 2)

    if length:
        if len(out) > length:
            raise ValueError("flat(): Arguments does not fit within `length` (= %d) bytes" % length)
        try:
            out += _filler_pad(filler, length - len(out))
        except StopIteration as e:
            # The original generator expression turned an exhausted filler into
            # RuntimeError (PEP 479); keep that behaviour.
            raise RuntimeError("generator raised StopIteration") from e

    return out

def fit(*args: Any, **kwargs: Any) -> bytes:
    """Legacy alias for :func:`flat`"""
    kwargs['stacklevel'] = kwargs.get('stacklevel', 0) + 1
    return flat(*args, **kwargs)

"""
    Generates a string from a dictionary mapping offsets to data to place at
    that offset.

    For each key-value pair in `pieces`, the key is either an offset or a byte
    sequence.  In the latter case, the offset will be the lowest index at which
    the sequence occurs in `filler`.  See examples below.

    Each piece of data is passed to :meth:`flat` along with the keyword
    arguments `word_size`, `endianness` and `sign`.

    Space between pieces of data is filled out using the iterable `filler`.  The
    `n`'th byte in the output will be byte at index ``n % len(iterable)`` byte
    in `filler` if it has finite length or the byte at index `n` otherwise.

    If `length` is given, the output will padded with bytes from `filler` to be
    this size.  If the output is longer than `length`, a :py:exc:`ValueError`
    exception is raised.

    If entries in `pieces` overlap, a :py:exc:`ValueError` exception is
    raised.

    Arguments:
      pieces: Offsets and values to output.
      length: The length of the output.
      filler: Iterable to use for padding.
      preprocessor (function): Gets called on every element to optionally
         transform the element before flattening. If :const:`None` is
         returned, then the original value is used.
      word_size (int): Word size of the converted integer (in bits).
      endianness (str): Endianness of the converted integer ("little"/"big").
      sign (str): Signedness of the converted integer (False/True)

    Examples:

    """

def signed(integer: int) -> int:
    return unpack(pack(integer), signed=True)

def unsigned(integer: int) -> int:
    return unpack(pack(integer))

def dd(dst, src, count: int = 0, skip: int = 0, seek: int = 0, truncate: bool = False):
    r"""dd(dst, src, count = 0, skip = 0, seek = 0, truncate = False) -> dst

    Inspired by the command line tool ``dd``, this function copies `count` byte
    values from offset `seek` in `src` to offset `skip` in `dst`.  If `count` is
    0, all of ``src[seek:]`` is copied.

    If `dst` is a mutable type it will be updated.  Otherwise, a new instance of
    the same type will be created.  In either case the result is returned.

    `src` can be an iterable of characters or integers, a string or a
    file object.  If it is an iterable of integers, each integer must be in the
    range [0;255].  If it is a string, its UTF-8 encoding will be used.

    The seek offset of file objects will be preserved.

    Arguments:
        dst: Supported types are :class:`file`, :class:`list`, :class:`tuple`,
             :class:`str` and :class:`bytearray`.
        src: An iterable of byte values (characters or integers), a string or
             a file object.
        count (int): How many bytes to copy.  If `count` is 0 or larger than
                     ``len(src[seek:])``, all bytes until the end of `src` are
                     copied.
        skip (int): Offset in `dst` to copy to.
        seek (int): Offset in `src` to copy from.
        truncate (bool): If :const:`True`, `dst` is truncated at the last copied
                         byte.

    Returns:
        A modified version of `dst`.  If `dst` is a mutable type it will be
        modified in-place.

    Examples:

        >>> dd(tuple('Hello!'), b'?', skip = 5)
        ('H', 'e', 'l', 'l', 'o', b'?')
        >>> dd(list('Hello!'), (63,), skip = 5)
        ['H', 'e', 'l', 'l', 'o', b'?']
        >>> buf = bytearray(b'Hello!')
        >>> dd(buf, b'?', skip = 5)
        bytearray(b'Hello?')
        >>> buf
        bytearray(b'Hello?')

    .. doctest::
        :options: +POSIX +TODO

        >>> _ = open('/tmp/foo', 'w').write('A' * 10)
        >>> dd(open('/tmp/foo'), open('/dev/zero'), skip = 3, count = 4).read()
        'AAA\x00\x00\x00\x00AAA'
        >>> _ = open('/tmp/foo', 'w').write('A' * 10)
        >>> dd(open('/tmp/foo'), open('/dev/zero'), skip = 3, count = 4, truncate = True).read()
        'AAA\x00\x00\x00\x00'
    """

    # Re-open file objects to make sure we have the mode right
    if hasattr(src, 'name'):
        src = open(src.name, 'rb')
    if hasattr(dst, 'name'):
        real_dst = dst
        dst = open(dst.name, 'rb+')

    # Special case: both `src` and `dst` are files, so we don't need to hold
    # everything in memory
    if isinstance(src, io.IOBase) and isinstance(dst, io.IOBase):
        src.seek(seek)
        dst.seek(skip)
        n = 0
        if count:
            while n < count:
                s = src.read(min(count - n, 0x1000))
                if not s:
                    break
                n += len(s)
                dst.write(s)
        else:
            while True:
                s = src.read(0x1000)
                if not s:
                    break
                n += len(s)
                dst.write(s)
        if truncate:
            dst.truncate(skip + n)
        src.close()
        dst.close()
        return real_dst

    # Otherwise get `src` in canonical form, i.e. a string of at most `count`
    # bytes
    if isinstance(src, str):
        if count:
            # The only way to know where the `seek`th byte is, is to decode, but
            # we only need to decode up to the first `seek + count` code points
            src = src[:seek + count].encode('utf8')
            # The code points may result in more that `seek + count` bytes
            src = src[seek : seek + count]
        else:
            src = src.encode('utf8')[seek:]

    elif isinstance(src, io.IOBase):
        src.seek(seek)
        src_ = b''
        if count:
            while len(src_) < count:
                s = src.read(count - len(src_))
                if not s:
                    break
                src_ += s
        else:
            while True:
                s = src.read()
                if not s:
                    break
                src_ += s
        src.close()
        src = src_

    elif isinstance(src, bytes):
        if count:
            src = src[seek : seek + count]
        else:
            src = src[seek:]

    elif isinstance(src, Sequence):
        src = src[seek:]
        src_ = b''
        for i, b in enumerate(src, seek):
            if count and i > count + seek:
                break
            if isinstance(b, bytes):
                src_ += b
            elif isinstance(b, int):
                if b > 255 or b < 0:
                    raise ValueError("dd(): Source value %d at index %d is not in range [0;255]" % (b, i))
                src_ += _p8lu(b)
            else:
                raise TypeError("dd(): Unsupported `src` element type: %r" % type(b))
        src = src_

    else:
        raise TypeError("dd(): Unsupported `src` type: %r" % type(src))

    # If truncate, then where?
    if truncate:
        truncate = skip + len(src)

    # UTF-8 encode unicode `dst`
    if isinstance(dst, str):
        dst = dst.encode('utf8')
        utf8 = True
    else:
        utf8 = False

    # Match on the type of `dst`
    if isinstance(dst, io.IOBase):
        dst.seek(skip)
        dst.write(src)
        if truncate:
            dst.truncate(truncate)
        dst.close()
        dst = real_dst

    elif isinstance(dst, (list, bytearray)):
        # A bytearray slice takes a byte string, while a list slice takes the
        # single-byte bytes objects that p8() returns.
        if isinstance(dst, bytearray):
            dst[skip : skip + len(src)] = src
        else:
            dst[skip : skip + len(src)] = list(map(p8, bytearray(src)))
        if truncate:
            while len(dst) > truncate:
                dst.pop()

    elif isinstance(dst, tuple):
        tail = dst[skip + len(src):]
        dst = dst[:skip] + tuple(map(p8, bytearray(src)))
        if not truncate:
            dst = dst + tail

    elif isinstance(dst, bytes):
        tail = dst[skip + len(src):]
        dst = dst[:skip] + src
        if not truncate:
            dst = dst + tail

    else:
        raise TypeError("dd(): Unsupported `dst` type: %r" % type(dst))

    if utf8 and isinstance(dst, bytes):
        dst = dst.decode('utf8')

    return dst

def _need_bytes(s: ASCIIStr | memoryview, level: int = 1, min_wrong: int = 0) -> bytes:
    if isinstance(s, bytes):
        return s   # already bytes
    if isinstance(s, (bytearray, memoryview)):
        return bytes(s)

    encoding = context.encoding
    errors = 'strict'
    worst = -1
    if encoding == 'auto':
        worst = s and max(map(ord, s)) or 0
        if worst > 255:
            encoding = 'UTF-8'
            errors = 'surrogateescape'
        elif worst > 127:
            encoding = 'ISO-8859-1'
        else:
            encoding = 'ASCII'

    if worst >= min_wrong:
        warnings.warn(f"Text is not bytes; assuming {encoding}, no guarantees. See https://docs.pwntools.com/#bytes",
                      BytesWarning, level + 2)
    return s.encode(encoding, errors)

def _need_text(s: ASCIIStr | object, level: int = 1) -> str:
    if isinstance(s, str):
        return s   # already text

    if not isinstance(s, (bytes, bytearray)):
        return repr(s)

    encoding = context.encoding
    errors = 'strict'
    if encoding == 'auto':
        for encoding in 'ASCII', 'UTF-8', 'ISO-8859-1':
            try:
                s.decode(encoding)
            except UnicodeDecodeError:
                pass
            else:
                break

    warnings.warn(f"Bytes is not text; assuming {encoding}, no guarantees. See https://docs.pwntools.com/#bytes",
                  BytesWarning, level + 2)
    return s.decode(encoding, errors)

def _encode(s: ASCIIStr | memoryview) -> bytes:
    if isinstance(s, bytes):
        return s   # already bytes
    if isinstance(s, (bytearray, memoryview)):
        return bytes(s)

    if context.encoding == 'auto':
        try:
            return s.encode('latin1')
        except UnicodeEncodeError:
            return s.encode('utf-8', 'surrogateescape')
    return s.encode(context.encoding)

def _decode(b: ASCIIStr) -> str:
    if isinstance(b, str):
        return b   # already text

    if context.encoding == 'auto':
        try:
            return b.decode('utf-8')
        except UnicodeDecodeError:
            return b.decode('latin1')
    return b.decode(context.encoding)

def overlap(*structs: bytes | tuple[bytes, int]) -> bytes:
    r"""overlap(*structs: bytes | tuple[bytes, int]) -> bytes

    Merge multiple byte sequences with possible positional offsets into a
    single overlapped bytes object. From lowest byte index, scan through
    every bytes object, if only one byte is non-zero, then the output will
    append that byte. If multiple non-zero bytes are found at the same index,
    an error will be thrown as these bytes objects can not be overlapped.

    If holes present as the bytes object has an ``offset`` or its length is
    not enough to align to the output bytes object length, these holes are
    set to ``\x00`` implicitly.

    See the examples below for how this function works.

    Arguments:
        *structs(bytes | tuple[bytes, int]): ``bytes`` objects like ``b'123'``
            or adding an optional offset like ``(b'123', 3)``. The ``offset``
            can be positive or negative or 0. ``bytes`` objects has an
            implicit offset 0.

    Returns:
        A **minimal** bytes object merged from input bytes objects.
        That means, offsets are aligned to 0 first to keep output minimal.

    Raises:
        BufferError: If multiple non-zero values appears at the same index

    Examples:

        >>> overlap(b'\x00123', b'a\x00\x00\x00b')
        b'a123b'
        >>> overlap(b'11\x00\x0022', (b'33\x00\x0044', 2))
        b'11332244'
        >>> overlap((b'123', -10), (b'45\x00', -6)) # not b'123\x0045\x00\x00\x00\x00'
        b'123\x0045\x00'
        >>> overlap((b'xx', 2), (b'yy', 0))
        b'yyxx'
        >>> overlap((b'123', 1), b'456')
        Traceback (most recent call last):
            ...
        BufferError: Conflicting value structs[0][0] = 0x31 and structs[1][1] = 0x35 when overlapping
    """
    if len(structs) == 0:
        return b''
    if len(structs) == 1:
        if isinstance(structs[0], tuple):
            return _need_bytes(structs[0][0])
        return _need_bytes(structs[0])  # structs[0] is bytes

    segments: list[tuple[bytes, int]] = [
        # ensure types
        (_need_bytes(elem[0]), int(elem[1]))
        if isinstance(elem, tuple) else
        (_need_bytes(elem), 0)
        for elem in structs
    ]

    # find lowest offset and subtract it to align offsets
    compensation = min(elem[1] for elem in segments)
    segments = [(elem[0], elem[1] - compensation) for elem in segments]

    length = max(len(elem[0]) + elem[1] for elem in segments)
    output = bytearray(length) # bytearray initialize all bytes as 0

    # overlap segments and fail if multiple non-zero value at the same index
    for seg_i, e in enumerate(segments):
        segment, offset = e
        for i, b in enumerate(segment):
            if b != 0:
                abs_idx = offset + i
                if output[abs_idx] == 0:
                    output[abs_idx] = b
                else:
                    old = output[abs_idx]
                    for seg_j, e in enumerate(segments[:seg_i]):
                        prev_seg, prev_off = e
                        if abs_idx < prev_off or abs_idx >= prev_off + len(prev_seg):
                            continue
                        j = abs_idx - prev_off
                        if old == prev_seg[abs_idx - prev_off]:
                            break
                    raise BufferError(
                        f'Conflicting value '
                        f'structs[{seg_j}][{j}] = {old:#x} '
                        f'and structs[{seg_i}][{i}] = {b:#x} '
                        f'when overlapping'
                    )

    return bytes(output)
