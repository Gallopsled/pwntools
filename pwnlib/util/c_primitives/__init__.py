r"""
A generic module to construct C data types with pure Python. Downstream data types may
combine basic types in ``ScalarType`` and ``CArray``, ``CStruct`` and ``CUnion`` in
this module to implement basically all C types.

This module provides some features that ``ctypes`` can not:

1. User may access composite variables with ``slice`` to fetch memory.
2. User may set composite members with ``bytes`` object.
3. Easy to layout arch-specific types or layout in packed form. e.g., layout pointer
   for 32-bit types but on 64-bit Python.
4. Directly return ``int`` on basic types.
5. Print composite types in a pwner-friendly form.

Examples:
    Now let's try to emulate a complicated composite type with the following signature:

    .. code-block:: c

        enum Token {
            NONE = 0,
            READ = 1,
            WRITE = 2,
        };

        enum __attribute__((packed)) Perm {
            R = 1,
            W = 2,
            X = 4,
        };

        typedef char Name[8];
        typedef unsigned short Scores[3];

        struct AutoHeader {
            char tag;
            enum Perm perm;
            void *cursor;
            enum Token kind;
            Name name;
        };

        struct __attribute__((packed)) ManualPair {
            unsigned short lo;
            void *target;
            unsigned int tail;
            unsigned int extra;
        };

        union Payload {
            char raw[0];
            Scores scores;
            struct ManualPair pair;
        };

        struct Packet {
            struct AutoHeader header;
            union Payload payload;
            enum Token tokens[2];
            enum Perm perm;
            void *handler;
        };

    >>> from pwnlib.util.c_primitives import *
    >>> from enum import IntEnum, IntFlag
    >>> from pwnlib.context import context
    >>> context.clear(arch='amd64')
    >>> class Token(IntEnum):
    ...     NONE = 0
    ...     READ = 1
    ...     WRITE = 2
    ...
    >>> class Perm(IntFlag):
    ...     R = 1
    ...     W = 2
    ...     X = 4
    ...
    >>> class CToken(CEnum):
    ...     _size_type_ = ScalarType.uint
    ...     _disp_type_ = Token
    ...
    >>> class CPerm(CFlag):
    ...     _size_type_ = ScalarType.uchar
    ...     _disp_type_ = Perm
    ...
    >>> class Name(CCharArray):
    ...     _count_ = 8
    ...
    >>> class Scores(CArray):
    ...     _type_ = ScalarType.ushort
    ...     _count_ = 3
    ...
    >>> Tokens = mk_anonymous_carray(CToken, 2)
    >>> class AutoHeader(CStruct):
    ...     _fields_ = [
    ...         ('tag', ScalarType.char),
    ...         ('perm', CPerm),
    ...         ('cursor', ScalarType.void_p),
    ...         ('kind', CToken),
    ...         ('name', Name),
    ...     ]
    ...
    >>> class ManualPair(CStruct):
    ...     # force offset, but not packed
    ...     _fields_ = [
    ...         ('lo', ScalarType.ushort, 0, 0),
    ...         ('target', ScalarType.void_p, 2, 2),
    ...         ('tail', ScalarType.uint, 10, 10),
    ...         ('extra', ScalarType.uint, 14, 14),
    ...     ]
    ...
    >>> class Payload(CUnion):
    ...     _fields_ = [
    ...         ('raw', mk_anonymous_cchararray(0)),
    ...         ('scores', Scores),
    ...         ('pair', ManualPair),
    ...     ]
    ...
    >>> class Packet(CStruct):
    ...     _fields_ = [
    ...         ('header', AutoHeader),
    ...         ('payload', Payload),
    ...         ('tokens', Tokens),
    ...         ('perm', CPerm),
    ...         ('handler', ScalarType.void_p),
    ...     ]
    ...
    >>> pkt = Packet()
    >>> pkt.payload.pair.offsetof('tail')
    10
    >>> len(pkt.payload)
    24
    >>> len(pkt)
    80
    >>> pkt.header.tag = b'M'
    >>> pkt.header.perm = Perm.R
    >>> pkt.header.cursor = 0x1122334455667788
    >>> pkt.header.kind = Token.READ + 0xaa00
    >>> pkt.header.name = b'payload!'
    >>> pkt.payload[:2] = b'\xef\xbe'
    >>> pkt.payload['pair'].target = 0x4041424344454647
    >>> pkt.payload.pair.tail = 0x21444150
    >>> pkt.tokens[0] = Token.READ
    >>> pkt.tokens[1] = 0x99
    >>> pkt.perm = Perm.X
    >>> pkt.handler = 0x7f0643fa3f60
    >>> pkt.header[12:20] = b'PWN!\x02'
    >>> pkt
    {
      +0x0  header = {
        +0x0  tag = 0x4d 'M',
        +0x1  perm = 0x1 <Perm.R: 1>,
        +0x8  cursor = 0x214e575055667788,
        +0x10 kind = 0x2 <Token.WRITE: 2>,
        +0x14 name = <70 61 79 6c 6f 61 64 21  |payload!|>,
      },
      +0x20 payload = {
        raw = <
          ef be 47 46 45 44 43 42 41 40 50 41 44 21 00 00  |..GFEDCBA@PAD!..|
          00 00 00 00 00 00 00 00                          |........|
        >,
        scores = [
          [0] = 0xbeef,
          [1] = 0x4647,
          [2] = 0x4445,
        ],
        pair = {
          +0x0 lo = 0xbeef,
          +0x2 target = 0x4041424344454647,
          +0xa tail = 0x21444150,
          +0xe extra = 0x0,
        },
      },
      +0x38 tokens = [
        [0] = 0x1 <Token.READ: 1>,
        [1] = 0x99,
      ],
      +0x40 perm = 0x4 <Perm.X: 4>,
      +0x48 handler = 0x7f0643fa3f60,
    }
    >>> print(pkt)
    {{'M', 0x1 <Perm.R>, 0x214e575055667788, 0x2 <Token.WRITE>, <70 61 79 6c 6f 61 64 21>}, {<ef be 47 46 45 44 43 42 41 40 50 41 44 21 00 00 00 00 00 00 00 00 00 00>, [0xbeef, 0x4647, 0x4445], {0xbeef, 0x4041424344454647, 0x21444150, 0x0}}, [0x1 <Token.READ>, 0x99], 0x4 <Perm.X>, 0x7f0643fa3f60}
    >>> pkt.header = b' ' * 0x100
    Traceback (most recent call last):
    ...
    ValueError: Setting bytes larger than AutoHeader
    >>> newscore = Scores()
    >>> pkt.payload['scores'] = newscore
    >>> print(pkt.payload.raw)
    <00 00 00 00 00 00 43 42 41 40 50 41 44 21 00 00 00 00 00 00 00 00 00 00>
"""

from pwnlib.util.c_primitives.c_array import (
    CArray,
    CCharArray,
    mk_anonymous_carray,
    mk_anonymous_cchararray,
)
from pwnlib.util.c_primitives.c_base import (
    CArrayItemT,
    BitFieldType,
    BytesLike,
    PwnValue,
    PwnType,
    _type,
)
from pwnlib.util.c_primitives.c_enum import CEnum, CFlag
from pwnlib.util.c_primitives.c_scalar import (
    CBool,
    CChar,
    CDouble,
    CFloat,
    CInt,
    CLong,
    CLongLong,
    CShort,
    CVoidP,
    CWCharT,
    ScalarType,
    mk_named_scalar,
)
from pwnlib.util.c_primitives.c_struct import CStruct, mk_anonymous_cstruct
from pwnlib.util.c_primitives.c_union import CUnion, mk_anonymous_cunion

__all__ = [
    'BitFieldType',
    'BytesLike',
    'CArray',
    'CArrayItemT',
    'CBool',
    'CChar',
    'CCharArray',
    'CDouble',
    'CEnum',
    'CFlag',
    'CFloat',
    'CInt',
    'CLong',
    'CLongLong',
    'CShort',
    'CStruct',
    'CUnion',
    'CVoidP',
    'CWCharT',
    'PwnType',
    'PwnValue',
    'ScalarType',
    '_type',
    'mk_anonymous_carray',
    'mk_anonymous_cchararray',
    'mk_anonymous_cstruct',
    'mk_anonymous_cunion',
    'mk_named_scalar',
]
