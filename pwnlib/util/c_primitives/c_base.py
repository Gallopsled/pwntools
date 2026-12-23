r"""
The base class implementation. Please refer to
:class:`~pwnlib.util.c_primitives.c_base.PwnValue` for actual documentation. Some edge
cases are covered by following doctests.

Coverage tests:
    Tests for __getitem__ and __setitem__:

    >>> from pwnlib.util.c_primitives import *
    >>> v = ScalarType.int64_t(memoryview(bytearray(b'AABBCCDD')))
    >>> v[1:3:0]
    Traceback (most recent call last):
    ...
    ValueError: slice step cannot be zero
    >>> v[::2]
    Traceback (most recent call last):
    ...
    ValueError: slice step must be 1 to access bytes
    >>> v['w']
    Traceback (most recent call last):
    ...
    TypeError: 'str' is not supported to access 'int64_t'
    >>> v[1:3:0] = b'x'
    Traceback (most recent call last):
    ...
    ValueError: slice step cannot be zero
    >>> v[::2] = b'x'
    Traceback (most recent call last):
    ...
    ValueError: slice step must be 1 to access bytes
    >>> v['w'] = b'x'
    Traceback (most recent call last):
    ...
    TypeError: 'str' is not supported to access 'int64_t'
    >>> v[1:4] = b'ABCD'
    Traceback (most recent call last):
    ...
    ValueError: Filling bytes larger than sliced memory
    >>> v[0:2] = 42  # only bytes-like values can be written
    Traceback (most recent call last):
    ...
    TypeError: 'int' object is not iterable

    Tests for __init__:

    >>> i32 = ScalarType.i32
    >>> i32(memoryview(b'12345678')[::2])
    Traceback (most recent call last):
    ...
    TypeError: memoryview: casts are restricted to C-contiguous views
    >>> i32(b'1')
    Traceback (most recent call last):
    ...
    ValueError: view is smaller than the i32 (4)
    >>> mk_anonymous_cchararray(0)()
    Traceback (most recent call last):
    ...
    BufferError: The len of char[] is 0, view must not be None
    >>> i32(b'1234')._pv_view.readonly
    False

    Tests for _get_layout:

    >>> mk_named_cscalar('whatever', i32, align=5)()
    Traceback (most recent call last):
    ...
    ValueError: Forced align must be a power of 2, not 5

    Tests for _copy_from:

    >>> int1 = (ScalarType.int * 1)()
    >>> int1[0] = b'0' * 8
    Traceback (most recent call last):
    ...
    ValueError: Setting bytes larger than int
    >>> var_arr = ScalarType.int * 0
    >>> var_struct = mk_anonymous_cstruct([('a', var_arr)])
    >>> var1 = var_struct(b'00000000')
    >>> var2 = var_struct(b'111111111111')
    >>> var1.a = var2.a
    >>> var2.a = var1.a

    Functions need to be implemented by subclasses:

    >>> PwnValue()
    Traceback (most recent call last):
    ...
    NotImplementedError
    >>> PwnValue._get_self(i32())
    Traceback (most recent call last):
    ...
    NotImplementedError
    >>> from io import StringIO
    >>> PwnValue._print_to_stream(i32(), StringIO(), False, 0)
    Traceback (most recent call last):
    ...
    NotImplementedError
"""

from __future__ import annotations

from io import StringIO, TextIOBase
from typing import Any

from pwnlib.context import context
from pwnlib.util.c_primitives.helpers import BytesLike, Layout, OSFingerprint, _type
from pwnlib.util.packing import _need_bytes, pack, unpack


class PwnValueMeta(type):
    """
    The meta class of :class:`~pwnlib.util.c_primitives.c_base.PwnValue` to implement
    some syntactic sugar. Use ``*`` to create anonymous array, just as what
    :mod:`~ctypes` does. Use ``@`` to create tuple for bitfield generation. See
    :class:`~pwnlib.util.c_primitives.c_array.CArray` and
    :class:`~pwnlib.util.c_primitives.c_struct.CStruct` for examples.
    """

    def __mul__(cls, count):
        from pwnlib.util.c_primitives.c_array import (
            mk_anonymous_carray,
            mk_anonymous_cchararray,
        )
        from pwnlib.util.c_primitives.c_scalar import CChar

        if issubclass(cls, CChar):
            return mk_anonymous_cchararray(count)
        return mk_anonymous_carray(cls, count)

    __rmul__ = __mul__

    def __matmul__(cls, value: int) -> tuple[type, int]:
        return (cls, value)

    __rmatmul__ = __matmul__


class PwnValue(metaclass=PwnValueMeta):
    """
    The base type of composite C types. DO NOT inherit this class when implementing a
    specific C type. Inherit specific classes like
    :class:`~pwnlib.util.c_primitives.c_struct.CStruct` instead.

    All variables, including basic C types, are not stored with value directly. Instead,
    the component offset and size is stored, and the actual value is fetched via memory.
    Every composite type stores a ``memoryview`` object on initialization (or creates a
    buffer to construct a ``memoryview`` object) so later variables can be read
    directly on memory. In this case, setting underlying memory buffer can affect
    variable value, helping pwners write exploits painlessly.

    Arguments:
        view: See :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Raises:
        ValueError: ``sizeof(view)`` is less than the size of the struct.
        TypeError: ``view`` is not C-continuous
        BufferError: ``sizeof(view) == 0`` (variable), and ``view`` is not provided.
    """

    # One target is the common case, so keep a tuple; the second distinct
    # context expands it to a dict. This is an optimization.
    _cache_: tuple[OSFingerprint, Layout] | dict[OSFingerprint, Layout]
    """
    Layout cache for each target (``context.{arch,os,endian,bits}``). For
    single context, cache is stored as a tuple; when looking up second
    context, the cache expands to a ``dict``.
    """
    _align_: int
    """
    Optional specific alignment for the type itself. (Not for inner types.)
    Leave it unset to follow default compiler behavior.

    This field is equivalent to set ``__attribute__((aligned(n)))`` on a type
    when writing C.

    This is looked up on the exact class only; it is intentionally not
    inherited.  A subclass that needs a custom alignment must set its own.

    .. important::
        Child class may fill this field to override default alignment.
    """
    _pv_variable: bool
    """
    Only composite types can be variable.

    This is looked up on the exact class only; it is intentionally not
    inherited, so a fixed-size subclass of a variable type stays fixed.
    """
    _pv_buf: bytearray | None
    """
    The underlying buffer for
    :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view` if anything but a
    ``memoryview`` is passed when constructing
    :class:`~pwnlib.util.c_primitives.c_base.PwnValue`.
    """
    _pv_view: memoryview
    """
    The view to manipulate the ``view`` argument. For a user, ``view`` can be:

    1. ``None``:
        A new buffer is allocated and assigned to
        :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_buf`. The size of the
        buffer is determined by actual type. Then a ``memoryview`` is created on the
        buffer. Great to create a completely empty composite type.
    2. ``memoryview``:
        No buffer will be allocated, ``view`` will be directly assigned to
        :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_view`. Basically this is
        used when constructing composite types recursively.
    3. ``bytes``, ``str`` or ``bytearray``:
        A new buffer is allocated and ``view`` will be copied into the buffer. The size
        of the buffer is determined by the actual type or the ``view`` provided by user
        depending on whether the actual type is variable. Then buffer is assigned to
        :attr:`~pwnlib.util.c_primitives.c_base.PwnValue._pv_buf` and ``memoryview`` is
        created on the buffer. Great to create a composite type instance with given
        bytes.
    """
    _pv_len: int
    _pv_ctx: OSFingerprint

    @staticmethod
    def _get_fingerprint(ctx: OSFingerprint | None) -> OSFingerprint:
        """
        Normalize context environment when initializing ``PwnValue`` instances
        to ensure the structure layout of types is expected.

        Arguments:
            ctx: Given context fingerprint or capture from current context.

        Returns:
            The context layout should bind to.
        """
        if ctx is None:
            return OSFingerprint(context.arch, context.os, context.bits, context.endian)
        return ctx

    def __init__(
        self,
        view: BytesLike | memoryview | None = None,
        ctx: OSFingerprint | None = None,
    ) -> None:
        self._pv_ctx = PwnValue._get_fingerprint(ctx)
        layout = type(self)._get_layout(self._pv_ctx)
        self._pv_len = layout.size
        if self._pv_len == 0 and view is None:
            raise BufferError(f'The len of {_type(self)} is 0, view must not be None')
        if view is None:
            self._pv_buf = bytearray(self._pv_len)
            self._pv_view = memoryview(self._pv_buf)
            return

        self._pv_buf = None
        if isinstance(view, (str, bytes, bytearray)):
            self._pv_buf = bytearray(_need_bytes(view))
            self._pv_view = memoryview(self._pv_buf)
        else:  # isinstance(view, memoryview)
            self._pv_view = view.cast('B')
        if len(self._pv_view) < self._pv_len:
            raise ValueError(f'view is smaller than the {_type(self)} ({self._pv_len})')
        if '_pv_variable' not in type(self).__dict__ or not type(self)._pv_variable:
            # _pv_variable is non-inheritable; see PwnValue._pv_variable.
            self._pv_view = self._pv_view[: self._pv_len]
        else:  # type(self)._pv_variable
            self._pv_len = len(self._pv_view)

    def _get_self(self) -> Any:
        """
        Return another object when accessing the member in some composite type. For
        example, user defines a ``long`` type in an array named ``arr``, then user
        expected to get the value of ``int(arr[0])`` instead of a
        :class:`~pwnlib.util.c_primitives.c_scalar.CInt` instance.

        .. hint::
            Child class should implement this method to define what to return when
            the element is accessed.
        """
        raise NotImplementedError

    def _unpack_view(self, size: int | None = None, start: int = 0) -> int:
        """
        Use :func:`~pwnlib.util.packing.unpack` to unpack the memory view.

        Arguments:
            size: How many bytes to unpack.
            start: The offset in the memory view to unpack.

        Returns:
            The number unpacked from the memory view.
        """
        if size is None:
            size = self._pv_len
        buf = bytes(self._pv_view[start : start + size])
        return unpack(buf, size * 8, endianness=self._pv_ctx.endian)

    def _pack_view(self, value: int, size: int | None = None, start: int = 0) -> None:
        """
        Use :func:`~pwnlib.util.packing.pack` to pack the memory view with given
        number.

        Arguments:
            value: The number to pack into memory view.
            size: How many bytes to pack.
            start: The offset in the memory view to pack.
        """
        if size is None:
            size = self._pv_len
        word = pack(value, size * 8, endianness=self._pv_ctx.endian)
        self._pv_view[start : start + size] = word

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, or an object of the same type.
        If buffer is smaller than ``self``, the rest part is filled with ``b'\\x00'``.

        .. important::
            Child class may extend this method to allow more ``value`` types, for
            example, ``int``. See :mod:`~pwnlib.util.c_primitives.c_scalar`.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.

        Examples:
            >>> from pwnlib.util.c_primitives import *
            >>> arr = mk_anonymous_carray(CInt, 1)()
            >>> print(arr)
            [0x0]
            >>> arr[0] = ScalarType.int(b'ABCD')
            >>> print(arr)
            [0x44434241]
            >>> arr[0] = CInt(b'DCBA')
            >>> print(arr)
            [0x41424344]
            >>> arr[0] = b'aa'
            >>> print(arr)
            [0x6161]
        """
        if isinstance(value, (str, bytes, bytearray)):
            b = _need_bytes(value)
            if len(b) > self._pv_len:
                raise ValueError(f'Setting bytes larger than {_type(self)}')
            self._pv_view[:] = b.ljust(self._pv_len, b'\x00')
        elif type(self) is type(value):
            if len(self) == len(value):
                self._pv_view[:] = value._pv_view[:]
            # For variable types
            elif len(self) > len(value):
                self._pv_view[: len(value)] = value._pv_view[:]
            else:
                self._pv_view[:] = value._pv_view[: len(self)]
        elif isinstance(value, type(self)) and len(value) == len(self):
            # still copy the type if strictly aligned with self
            self._pv_view[:] = value._pv_view[:]
        else:
            return type(value)
        return None

    @classmethod
    def _get_layout(cls, ctx: OSFingerprint) -> Layout:
        """
        Returns the layout of the type with given context. In any case this method
        should be called to utilize the cache mechanism to speed up layout calculating.
        """
        if '_cache_' in cls.__dict__:
            if isinstance(cls._cache_, tuple) and cls._cache_[0] == ctx:
                return cls._cache_[1]
            if isinstance(cls._cache_, dict) and cls._cache_.get(ctx):
                return cls._cache_[ctx]

        layout = cls._calc_layout(ctx)
        if '_align_' in cls.__dict__:
            align = cls._align_
            if align <= 0 or (align & (align - 1)):
                raise ValueError(f'Forced align must be a power of 2, not {align}')
            layout.align = align

        if '_cache_' not in cls.__dict__:
            cls._cache_ = (ctx, layout)
        elif isinstance(cls._cache_, tuple):  # we need to expand it
            old_ctx, old_layout = cls._cache_
            cls._cache_ = {}
            cls._cache_[old_ctx] = old_layout
            cls._cache_[ctx] = layout
        else:  # isinstance(cls._cache_, dict)
            cls._cache_[ctx] = layout

        return layout

    @classmethod
    def _calc_layout(cls, ctx: OSFingerprint) -> Layout:
        """
        Calculates the size and offset of the type to fill up the layout cache.

        .. hint::
            Child class should implement this function to calculate the layout
            of itself.

        Arguments:
            ctx: ``arch`` and ``os`` when invoking ``_get_layout`` of the
                 type.
        """
        raise NotImplementedError

    _print_setup: dict[bool, tuple[int, str, str]] = {
        True: (2, '\n', '\n'),
        False: (0, ' ', ''),
    }
    """
    A convenient dict to help user get ``step``, ``separator`` and
    ``opening_separator`` when running
    :meth:`~pwnlib.util.c_primitives.c_base.PwnValue._print_to_stream`.
    """

    @staticmethod
    def _remove_non_verbose_tail(s: TextIOBase, v: bool) -> None:
        """
        For iterable elements, you may want to remove trailing separator for
        simplicity. E.g. when writing [1, 2], you may write '[', '1, ' and
        '2, ', then removing the trailing ', ' and add ']' back.
        """
        if not v:
            s.seek(s.tell() - 2)
            s.truncate()

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        """
        Recursively print composite itself into an IO stream. This function is invoked
        by ``repr`` and ``str`` to print the object into a string.

        .. important::
            Child class may implement this method to achieve customized object output.

        Arguments:
            s: The stream to write into.
            v: ``True`` if writing for ``repr``, ``False`` if writing for ``str``.
            indent: The current indentation.
        """
        raise NotImplementedError

    def __str__(self) -> str:
        with StringIO() as s:
            self._print_to_stream(s, False, 0)
            return s.getvalue()

    def __repr__(self) -> str:
        with StringIO() as s:
            self._print_to_stream(s, True, 0)
            return s.getvalue()

    def __len__(self) -> int:
        """
        Returns how many bytes does the type holds.
        """
        return self._pv_len

    def __bytes__(self) -> bytes:
        return bytes(self._pv_view)

    def __flat__(self) -> bytes:
        """
        When calling :func:`~pwnlib.util.packing.flat` on
        :class:`~pwnlib.util.c_primitives.c_base.PwnValue` instances, they are expanded
        to bytes.

        Examples:
            >>> from pwnlib.util.c_primitives import *
            >>> from pwnlib.util.packing import flat
            >>> value = ScalarType.int()
            >>> value._copy_from(0x44434241)
            >>> flat(value, b'!')
            b'ABCD!'
        """
        return bytes(self)

    def __eq__(self, value: object, /) -> bool:
        """
        When comparing :class:`~pwnlib.util.c_primitives.c_base.PwnValue` against some
        object, if the object is bytes-like, underlying memory bytes is compared. If
        the object is the same type, comparing underlying memory is also the fastest
        method.

        Examples:
            >>> from pwnlib.util.c_primitives.c_scalar import ScalarType
            >>> v = ScalarType.int(b'1234')
            >>> v == b'1234'
            True
            >>> barr = bytearray(4)
            >>> barr[:] = b'1234'
            >>> v == ScalarType.int(barr)
            True
            >>> v == b'4321'
            False
            >>> v == [0x44, 0x43, 0x42, 0x41]
            False
        """
        if isinstance(value, (str, bytes, bytearray)):
            return self._pv_view == _need_bytes(value)
        if not isinstance(value, PwnValue) or type(self) is not type(value):
            return False
        return self._pv_view == value._pv_view

    def __getitem__(self, key: slice) -> bytes:
        """
        All :class:`~pwnlib.util.c_primitives.c_base.PwnValue` instances can be
        accessed by slice, the slice object will be passed to the underlying
        ``memoryview`` and return ``bytes`` back.

        Raises:
            ValueError: The slice step is not 1.
            TypeError: ``key`` is not supported.

        Examples:
            >>> from pwnlib.util.c_primitives.c_scalar import ScalarType
            >>> v = ScalarType.int64_t(b'AABBCCDD')
            >>> v[1:3]
            b'AB'
            >>> v[-100:100]
            b'AABBCCDD'
        """
        if isinstance(key, slice):
            start, stop, step = key.indices(self._pv_len)
            if step != 1:
                raise ValueError('slice step must be 1 to access bytes')
            return bytes(self._pv_view[start:stop])
        raise TypeError(f"'{_type(key)}' is not supported to access '{_type(self)}'")

    def __setitem__(self, key: slice, value: BytesLike) -> None:
        """
        All :class:`~pwnlib.util.c_primitives.c_base.PwnValue` instances can be
        accessed by slice, user can set the underlying memory with given slice and
        bytes. ``value`` should never be larger than the underlying memory view. If
        ``value`` is smaller than the memory view, the rest part is filled with
        ``b'\\x00'``.

        Raises:
            ValueError: The slice step is not 1, or user-provided bytes is larger
                        than the underlying memory view.
            TypeError: ``key`` is not supported.

        Examples:
            >>> from pwnlib.util.c_primitives.c_scalar import ScalarType
            >>> buf = bytearray(8)
            >>> v = ScalarType.int64_t(memoryview(buf))
            >>> v[1:3] = b'AB'
            >>> bytes(buf[1:3])
            b'AB'
        """
        if isinstance(key, slice):
            start, stop, step = key.indices(self._pv_len)
            if step != 1:
                raise ValueError('slice step must be 1 to access bytes')
            data = _need_bytes(value)
            if len(data) > stop - start:
                raise ValueError('Filling bytes larger than sliced memory')
            self._pv_view[start:stop] = data.ljust(stop - start, b'\x00')
            return
        raise TypeError(f"'{_type(key)}' is not supported to access '{_type(self)}'")
