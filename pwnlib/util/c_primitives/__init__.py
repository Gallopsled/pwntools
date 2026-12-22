r"""
A generic module to construct C data types with pure Python. Downstream data types may
combine :class:`~pwnlib.util.c_primitives.c_array.CArray`,
:class:`~pwnlib.util.c_primitives.c_struct.CStruct` and
:class:`~pwnlib.util.c_primitives.c_union.CUnion` with scalar types in
:class:`~pwnlib.util.c_primitives.c_scalar.ScalarType` in this module to implement
basically all C types.

To demonstrate meaningful numbers, you can inherit
:class:`~pwnlib.util.c_primitives.c_enum.CEnum` or
:class:`~pwnlib.util.c_primitives.c_enum.CFlag` with given integer type. For example,
you can visualize the ``_flags`` in ``_IO_FILE`` from glibc with
:class:`~pwnlib.util.c_primitives.c_enum.CFlag`.

This module provides some features that :mod:`~ctypes` can not:

1. User may access composite variables with ``slice`` to fetch memory.
2. User may set composite members with ``bytes`` object.
3. Easy to layout arch-specific types or layout in packed form. e.g., layout pointer
   for ``mipsbe`` target but on ``amd64`` Python.
4. Directly return ``int`` on basic types.
5. Print composite types in a pwner-friendly form.

For detailed documentations, please refer to corresponding modules. This package is
built for struct developers, not for generic pwners. If you would like to implement
some common types in daily hacking for agile structure construction, please read the
documentations. If you would like to use dedicated structures, e.g., ``_IO_FILE``,
please refer to documentations of the structure.

Developing guide for c_primitives implementations:
    When you are writing CStruct or CUnion subclasses, don't forget to add type hints
    to enable auto-completing capabilities for IDEs. Write the type when element is
    accessed, not the type of the element. For CInt subclasses, please write ``int``,
    for CArray instances, please write ``PwnArray[int]`` or something like that.
    You may want to tune some options for subclasses, for example, ``_packed_``
    for CStruct, ``_align_`` for force alignment. You can override
    ``_print_to_stream`` to customize object output, or ``_get_self`` to return
    different value when it is dereferenced by composite types. If you created a new
    type, please confirm that ``_calc_layout`` is overridden, you may also want to
    extend ``_copy_from`` to support more types to assign the object.

Down below is a complex type example showing how to create a forged JS type and
get its memory.

.. code-block:: c

    enum JStype {
        SMALLINT = 0,
        BIGINT = 1,
        FLOAT = 2,
        FUNC = 3,
        STRING = 4,
        TYPE_IN_JS = 5,
        NULL = 6
    };
    #define JS_HEAPVAR 1
    #define JS_OPTIMIZED 2
    #define JS_NATIVE 4
    struct JSstring __attribute__((packed)) {
        void *buf;
        uint32_t size;
    };
    typedef void func_t(void *);
    union JSbase {
        int64_t number;
        double _double;
        func_t *function;
        void *description;
        struct JSstring string;
    };
    struct JSobject {
        uint16_t int_type: 5;
        uint16_t flags: 5;
        uint64_t hash;
        union JSbase base;
        void *code_blob;
        char ext[0] __attribute__((aligned(16)));
    };

Examples:
    >>> from pwnlib.util.c_primitives import *
    >>> from pwnlib.context import context
    >>> from pwnlib.util.packing import flat
    >>> context.clear(arch='amd64')
    >>> class JStype(CEnum):
    ...     _size_type_ = ScalarType.u16
    ...     SMALLINT = 0
    ...     BIGINT = 1
    ...     FLOAT = 2
    ...     FUNC = 3
    ...     STRING = 4
    ...     TYPE_IN_JS = 5
    ...     NULL = 6
    ...
    >>> class JSflag(CFlag):
    ...     _size_type_ = ScalarType.u16
    ...     NATIVE = 4
    ...     OPTIMIZED = 2
    ...     HEAPVAR = 1
    ...
    >>> class JSstring(CStruct):
    ...     _fields_ = [
    ...         ('buf', ScalarType.void_p),
    ...         ('size', ScalarType.uint32_t),
    ...     ]
    ...     _packed_ = True
    ...     buf: int
    ...     size: int
    ...
    >>> class JSbase(CUnion):
    ...     _fields_ = [
    ...         ('number', ScalarType.int64_t),
    ...         ('double', ScalarType.double),
    ...         ('function', ScalarType.void_p),
    ...         ('description', ScalarType.void_p),
    ...         ('string', JSstring),
    ...     ]
    ...     number: int
    ...     double: float
    ...     function: int
    ...     description: int
    ...     string: JSstring
    ...
    >>> class JSobject(CStruct):
    ...     _fields_ = [
    ...         ('int_type', JStype @ 5),
    ...         ('flags', JSflag @ 5),
    ...         ('hash', ScalarType.uint64_t),
    ...         ('base', JSbase),
    ...         ('code_blob', ScalarType.void_p),
    ...         ('ext', mk_anonymous_cchararray(0, 16)),
    ...     ]
    ...     int_type: int
    ...     flags: int
    ...     hash: int
    ...     base: JSbase
    ...     code_blob: int
    ...     ext: PwnArray[int]
    ...
    >>> jsobj = JSobject()
    >>> jsobj.int_type = JStype.FUNC
    >>> jsobj.flags = JSflag.HEAPVAR | JSflag.OPTIMIZED
    >>> jsobj.base.function = 0x563f36ea8010
    >>> jsobj.hash = bytes.fromhex('3b18c8b4ef303702')
    >>> jsobj.code_blob = 0x7f2abda15200
    >>> print(jsobj)
    {0x3 <JStype.FUNC>, 0x3 <JSflag.OPTIMIZED|HEAPVAR>, 0x23730efb4c8183b, {0x563f36ea8010, 4.6852000270113e-310, 0x563f36ea8010, 0x563f36ea8010, {0x563f36ea8010, 0x0}}, 0x7f2abda15200, <>}
    >>> extobj = JSobject(bytes(jsobj) + b'\xaa\xbbEXTRA CONTENT\xcc\xdd')
    >>> extobj['hash'] = bytes.fromhex('12789765b292ae7b')
    >>> extobj['flags']
    3
    >>> extobj.base.double
    4.6852000270113e-310
    >>> extobj
    {
      +0x0  int_type = 0x3 <JStype.FUNC: 3>,
      +0x0  flags = 0x3 <JSflag.OPTIMIZED|HEAPVAR: 3>,
      +0x8  hash = 0x7bae92b265977812,
      +0x10 base = {
        number = 0x563f36ea8010,
        double = 4.6852000270113e-310,
        function = 0x563f36ea8010,
        description = 0x563f36ea8010,
        string = {
          +0x0 buf = 0x563f36ea8010,
          +0x8 size = 0x0,
        },
      },
      +0x20 code_blob = 0x7f2abda15200,
      +0x30 ext = <
        aa bb 45 58 54 52 41 20 43 4f 4e 54 45 4e 54 cc  |..EXTRA CONTENT.|
        dd                                               |.|
      >,
    }
    >>> code_off = extobj.offsetof('code_blob')
    >>> extobj[code_off + 2:code_off + 4]
    b'\xa1\xbd'
    >>> extobj.base.string[9:10] = b'\x80'
    >>> extobj.base
    {
      number = 0x563f36ea8010,
      double = 4.6852000270113e-310,
      function = 0x563f36ea8010,
      description = 0x563f36ea8010,
      string = {
        +0x0 buf = 0x563f36ea8010,
        +0x8 size = 0x8000,
      },
    }
    >>> bytes(extobj)
    b'c\x00\x00\x00\x00\x00\x00\x00\x12x\x97e\xb2\x92\xae{\x10\x80\xea6?V\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00R\xa1\xbd*\x7f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xaa\xbbEXTRA CONTENT\xcc\xdd'
    >>> flat(extobj) == bytes(extobj)
    True
    >>> len(extobj)
    65
    >>> len(jsobj)
    48
    >>> len(extobj.base.string)
    12
    >>> context.clear()
"""

from pwnlib.util.c_primitives.c_array import (
    CArray,
    CCharArray,
    PwnArray,
    mk_anonymous_carray,
    mk_anonymous_cchararray,
)
from pwnlib.util.c_primitives.c_base import PwnValue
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
    mk_named_cscalar,
)
from pwnlib.util.c_primitives.c_struct import CStruct, mk_anonymous_cstruct
from pwnlib.util.c_primitives.c_union import CUnion, mk_anonymous_cunion
from pwnlib.util.c_primitives.helpers import (
    BitField,
    Layout,
    PwnType,
    _type,
)

__all__ = [
    'BitField',
    'CArray',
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
    'Layout',
    'PwnArray',
    'PwnType',
    'PwnValue',
    'ScalarType',
    '_type',
    'mk_anonymous_carray',
    'mk_anonymous_cchararray',
    'mk_anonymous_cstruct',
    'mk_anonymous_cunion',
    'mk_named_cscalar',
]
