from __future__ import annotations

from io import StringIO, TextIOBase
from typing import Any

from pwnlib.context import context
from pwnlib.util.c_primitives.helpers import BytesLike, Layout, OSFingerprint, _type
from pwnlib.util.packing import _need_bytes, pack, unpack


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

    # One target is the common case, so keep a tuple; the second distinct
    # context expands it to a dict. This is an optimization.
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
    _pv_view: memoryview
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
        if self._pv_len == 0 and (view is None or len(view) == 0):
            raise BufferError(f'The len of {_type(self)} is 0, view must not be empty')
        if view is None:
            self._pv_buf = bytearray(self._pv_len)
            self._pv_view = memoryview(self._pv_buf)
            return

        self._pv_buf = None
        if isinstance(view, (str, bytes, bytearray)):
            self._pv_view = memoryview(_need_bytes(view))
        elif isinstance(view, memoryview):
            self._pv_view = view.cast('B')
        if len(self._pv_view) < self._pv_len:
            raise ValueError(f'view is smaller than the {_type(self)} ({self._pv_len})')
        if '_pv_variable' not in type(self).__dict__ or not type(self)._pv_variable:
            # _pv_variable is non-inheritable; see PwnValue._pv_variable.
            self._pv_view = self._pv_view[: self._pv_len]
        elif '_pv_variable' in type(self).__dict__ and type(self)._pv_variable:
            self._pv_len = len(self._pv_view)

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
            size = self._pv_len
        buf = bytes(self._pv_view[start : start + size])
        return unpack(buf, size * 8, endianness=self._pv_ctx.endian)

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
            size = self._pv_len
        word = pack(value, size * 8, endianness=self._pv_ctx.endian)
        self._pv_view[start : start + size] = word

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
        return self._pv_len

    def __bytes__(self) -> bytes:
        return bytes(self._pv_view)

    def __flat__(self) -> bytes:
        return bytes(self)

    def __eq__(self, value: object, /) -> bool:
        if isinstance(value, (str, bytes, bytearray)):
            return self._pv_view == _need_bytes(value)
        if not isinstance(value, PwnValue) or type(self) is not type(value):
            return False
        return self._pv_view == value._pv_view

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
            start += self._pv_len
        elif start > self._pv_len:
            start = self._pv_len
        if stop is None:
            stop = self._pv_len
        elif stop < 0:
            stop += self._pv_len
        elif stop > self._pv_len:
            stop = self._pv_len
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
            return bytes(self._pv_view[self._normalize_slice(subscript)])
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
            self._pv_view[s] = data.ljust(s.stop - s.start, b'\x00')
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
