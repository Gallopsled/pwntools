GDB Python API
==============

With ``api=True``, :func:`pwnlib.gdb.attach` returns a tuple of the PID of the GDB
process and a :class:`pwnlib.gdb.Gdb` object, and :func:`pwnlib.gdb.debug` stores
the object in the ``gdb`` attribute of the tube it returns.

.. autoclass:: pwnlib.gdb.Gdb
   :members:

.. autoclass:: pwnlib.gdb.Breakpoint
   :members:

.. autoclass:: pwnlib.gdb.FinishBreakpoint
   :members:
