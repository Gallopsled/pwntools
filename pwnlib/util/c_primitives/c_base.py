from __future__ import annotations

import builtins
from enum import Enum
from io import StringIO, TextIOBase
from typing import Any, Generic, TypeAlias, TypeVar, overload
from dataclasses import dataclass, field

from pwnlib.context import context
from pwnlib.util.packing import _need_bytes, pack, unpack

BytesLike: TypeAlias = str | bytes | bytearray
PwnType: TypeAlias = type['PwnValue']
BitFieldType: TypeAlias = 'PwnType | tuple[PwnType, int]'
CArrayItemT = TypeVar('CArrayItemT', bound='PwnValue')


def _type(o: Any) -> str:
    """
    A helper function to get a simplified type name of an object.

    Arguments:
        o: An ``object`` or a ``type``. If ``o`` is ``object``, cast it to ``type``
        first.

    Returns:
        The simplified type name of ``o``.

    Examples:
        >>> from pwnlib.util import c_primitives
        >>> c_primitives._type('')
        'str'
        >>> c_primitives._type(str)
        'str'
    """
    if isinstance(o, type):
        return o.__name__
    return type(o).__name__


def _align_up(n: int, align: int) -> int:
    """
    A convenient function to align up ``n`` to the ``align`` boundary.
    """
    return (n + align - 1) // align * align


"""
Basic C types presented in enum. Types from ``ctypes`` is not reliable because on
x86_64, ``c_longlong is c_long``, which means we have no way to distinguish it to
calculate correct size when crossing architecture. This enum implement functions
to provide correct type size and alignment on each platform in a hacky way.

The basic data types are gathered by looking up keywords and including ``stdint.h``
and ``stddef.h``.
"""


@dataclass(slots=True, frozen=True)
class OSFingerprint:
    """
    A simple dataclass to capture the context when initializing structures.
    """

    arch: str
    os: str
    bits: int
    endian: str


@dataclass(slots=True)
class BitField:
    """
    A simple dataclass to help defining and processing integer bitfields. Only
    used in ``CStruct``.
    """

    start: int
    """
    The index of the lowest bit of the bitfield.
    """
    length: int
    """
    How many bits the bitfield takes.
    """
    mask: int = field(init=False, repr=False)
    """
    The mask covering every bit of the bitfield within the holding integer.
    For example, ``start=4``, ``length=4`` generates ``mask=0xf0``.
    """

    def __post_init__(self) -> None:
        self.mask = ((1 << self.length) - 1) << self.start

    def extract(self, word: int) -> int:
        """
        Read the value of the bitfield out of ``word``, the integer holding it.
        """
        return (word & self.mask) >> self.start

    def insert(self, word: int, value: int) -> int:
        """
        Return ``word`` with the bitfield replaced by ``value``. ``value`` is stored
        as an unsigned number, so a negative ``value`` wraps within the bitfield.

        Raises:
            ValueError: ``value`` does not fit in the bitfield.
        """
        lowmask = self.mask >> self.start
        real_value = value if value >= 0 else value + lowmask + 1
        if real_value < 0 or real_value > lowmask:
            raise ValueError(f'{value=} is out of [0, {lowmask}]')
        return (word & ~self.mask) | ((value & lowmask) << self.start)


@dataclass(match_args=False, slots=True)
class Layout:
    """
    A simple dataclass to record the layout of a type. Then the type will cache
    the layout to speed up later access.
    """

    size: int
    """
    How many bytes does the type occupies.
    """
    align: int
    """
    The alignment requirement for the type.
    """
    offsets: dict[str, int] = field(default_factory=dict)
    """
    The cache for field offsets in the struct. Only filled in when
    constructing ``CStruct``, hence empty for every other type.
    """
    bitfields: dict[str, BitField] = field(default_factory=dict)
    """
    The cache for bitfield instances, generated during layout initialization
    and used when creating ``CInt`` instances. Only filled in when
    constructing ``CStruct``.
    """


class PwnValue:
    """
    The base type of composite C types. DO NOT inherit this class when implementing
    a specific C type. Use specific class down below.

    All variables, including basic C types, are not stored with value directly. Instead,
    the component offset and size is stored, and the actual value is fetched via memory.
    Every composite type stores a ``memoryview`` object on initialization (or creates a
    buffer to construct a ``memoryview`` object) so later variables can be read
    directly on memory. In this case, setting underlying memory buffer can affect
    variable value, helping pwners write exploits painlessly.

    Arguments:
        view: Pass an existing memory view so that variables will be placed on that
              region of memory later, or ``None`` to allocate a new region of memory
              to place variables. Passing ``str`` or ``bytes`` is equivalent to
              passing the underlying memoryview.
        ctx: The context when initializing structure. Set to ``None`` to capture
             context when initializing.

    Raises:
        ValueError: ``sizeof(view)`` is less than the size of the struct.
        TypeError: ``view`` is not C-continuous

    Examples:
        You can't create :py:class:`PwnValue` with noncontinuous memoryview.
        The underlying buffer (if specified) can not be too small to hold the type.

        >>> from pwnlib.util.c_primitives.c_scalar import CInt
        >>> view = memoryview(b'12345678')[::2]
        >>> CInt(view)
        Traceback (most recent call last):
        ...
        TypeError: memoryview: casts are restricted to C-contiguous views
        >>> CInt(b'1')
        Traceback (most recent call last):
        ...
        ValueError: view is smaller than the CInt (4)
    """

    _cache_: tuple[OSFingerprint, Layout] | dict[OSFingerprint, Layout]
    """
    Layout cache for each target (``context.arch`` + ``context.os``). For
    single context, cache is stored as a tuple; when looking up second
    context, the cache expands to a ``dict``.
    """
    _align_: int
    """
    Optional specific alignment for the type itself. (Not for inner types.)
    Leave it unset to follow default compiler behavior.

    .. important::
        Child class may fill this field to override default alignment.
    """
    _variable: bool
    """
    Only composite types can be variable.
    """
    _buf: bytearray | None
    _view: memoryview
    _len: int
    _ctx: OSFingerprint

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
        self._ctx = PwnValue._get_fingerprint(ctx)
        layout = type(self)._get_layout(self._ctx)
        self._len = layout.size
        if self._len == 0 and (view is None or len(view) == 0):
            raise BufferError(f'The len of {_type(self)} is 0, view must not be empty')
        if view is None:
            self._buf = bytearray(self._len)
            self._view = memoryview(self._buf)
            return

        self._buf = None
        if isinstance(view, (str, bytes, bytearray)):
            self._view = memoryview(_need_bytes(view))
        elif isinstance(view, memoryview):
            self._view = view.cast('B')
        if len(self._view) < self._len:
            raise ValueError(f'view is smaller than the {_type(self)} ({self._len})')
        if '_variable' not in type(self).__dict__ or not type(self)._variable:
            # _variable attribute for composite types has been initialized
            # during _get_layout
            self._view = self._view[: self._len]
        elif '_variable' in type(self).__dict__ and type(self)._variable:
            self._len = len(self._view)

    def _get_self(self) -> Any:
        """
        Return another object when accessing the member in some composite type.
        For example, user defines a ``long`` type in an array named ``arr``,
        then user expected to get the value of ``int(arr[0])`` instead of
        a :py:class:`pwnlib.util.c_primitives.CInt` instance.

        .. hint::
            Child class should implement this method to define what to return when
            the element is accessed.
        """
        raise NotImplementedError

    def _unpack_view(self, size: int | None = None, start: int = 0) -> int:
        """
        Use :py:func:`pwnlib.util.packing.unpack` to unpack the memory view.

        Arguments:
            size: How many bytes to unpack.
            start: The offset in the memory view to unpack.

        Returns:
            The number unpacked from the memory view.
        """
        if size is None:
            size = self._len
        buf = bytes(self._view[start : start + size])
        return unpack(buf, size * 8, endianness=self._ctx.endian)

    def _pack_view(self, value: int, size: int | None = None, start: int = 0) -> None:
        """
        Use :py:func:`pwnlib.util.packing.pack` to pack the memory view with
        given number.

        Arguments:
            value: The number to pack into memory view.
            size: How many bytes to pack.
            start: The offset in the memory view to pack.
        """
        if size is None:
            size = self._len
        word = pack(value, size * 8, endianness=self._ctx.endian)
        self._view[start : start + size] = word

    def _copy_from(self, value: Any) -> type[Any] | None:
        """
        Sets a variable with a buffer, or an object of the same type.

        .. important::
            Child class may extend this method to allow more ``value`` types,
            for example, ``int``. See :py:mod:`pwnlib.util.c_primitives.c_scalar`.

        Arguments:
            value: The object to set up current object buffer.

        Returns:
            ``None`` if succeeded, or the type of ``value``.
        """
        if isinstance(value, (str, bytes, bytearray)):
            b = _need_bytes(value)
            if len(b) > self._len:
                raise ValueError(f'Setting bytes larger than {_type(self)}')
            self._view[:] = b.ljust(self._len, b'\x00')
        elif type(self) is type(value):
            if len(self) == len(value):
                self._view[:] = value._view[:]
            # For variable types
            elif len(self) > len(value):
                self._view[: len(value)] = value._view[:]
            else:
                self._view[:] = value._view[: len(self)]
        elif isinstance(value, type(self)) and len(value) == len(self):
            # still copy the type if strictly aligned with self
            self._view[:] = value._view[:]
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
    ``opening_separator`` when running :py:meth:`_print_to_stream`.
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
        return self._len

    def __bytes__(self) -> bytes:
        return bytes(self._view)

    def __flat__(self) -> bytes:
        return bytes(self)

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, (str, bytes, bytearray)):
            return self._view == _need_bytes(value)
        if not isinstance(value, PwnValue) or type(self) is not type(value):
            return False
        return self._view == value._view

    def _normalize_slice(self, s: slice) -> slice:
        """
        Normalize ``start`` and ``stop`` in the slice and reject ``step`` if not
        ``None`` so that the slice can be passed to access the underlying memory view.

        Arguments:
            s: A ``slice`` from user's code.

        Returns:
            A ``slice`` within the range of ``[0, self._len)``.

        Raises:
            ValueError: ``step`` is not ``None`` in user's slice.
            IndexError: Index in slice is illegal against underlying memory view.
        """
        if s.step is not None:
            raise ValueError(f'Slice step is not supported')
        start = s.start
        stop = s.stop
        if start is None:
            start = 0
        elif start < 0:
            start += self._len
        elif start > self._len:
            start = self._len
        if stop is None:
            stop = self._len
        elif stop < 0:
            stop += self._len
        elif stop > self._len:
            stop = self._len
        if start < 0 or stop < 0:
            raise IndexError(f'Illegal index on memoryview')
        if start >= stop:
            raise IndexError(f'Illegal access range on memoryview')
        return slice(start, stop, None)

    def _get_slice(self, subscript: Any) -> bytes | None:
        """
        A helper method to allow user to get object's underlying memory with ``slice``.

        Arguments:
            subscript: The key within ``[]`` when user tries to access ``PwnValue``
                       instance.

        Returns:
            A ``bytes`` object if user is accessing ``PwnValue`` with ``slice``, or else
            the ``None``.

        Raises:
            IndexError: See :func:`pwnlib.util.c_primitives.PwnValue._normalize_slice`.
            ValueError: See :func:`pwnlib.util.c_primitives.PwnValue._normalize_slice`.
        """
        if isinstance(subscript, slice):
            return bytes(self._view[self._normalize_slice(subscript)])
        return None

    def _set_slice(self, subscript: Any, value: Any) -> bool:
        """
        A helper method to allow user to set object's underlying memory with ``slice``
        and a buffer.

        Arguments:
            subscript: The key within ``[]`` when user tries to access ``PwnValue``
                       instance.

        Returns:
            Whether the underlying memory view is set with ``value`` successfully.

        Raises:
            IndexError: See :func:`pwnlib.util.c_primitives.PwnValue._normalize_slice`.
            ValueError: See :func:`pwnlib.util.c_primitives.PwnValue._normalize_slice`.
                        Setting memory view with ``value`` which is incompatible with
                        ``bytes``, or ``value`` is larger than memory view.
        """
        if isinstance(subscript, slice):
            s = self._normalize_slice(subscript)

            if not isinstance(value, (bytes, bytearray, str)):
                raise ValueError(f"Can't fill memory with {_type(value)}")
            data = _need_bytes(value)
            if len(data) > s.stop - s.start:
                raise ValueError(f'Filling bytes larger than sliced memory')
            self._view[s] = data.ljust(s.stop - s.start, b'\x00')
            return True
        return False

    def __getitem__(self, key: slice) -> bytes:
        b = self._get_slice(key)
        if b is not None:
            return b
        raise ValueError(f"'{_type(key)}' is not supported to access '{_type(self)}'")

    def __setitem__(self, key: slice, value: BytesLike) -> None:
        if self._set_slice(key, value):
            return
        raise ValueError(f"'{_type(key)}' is not supported to access '{_type(self)}'")
