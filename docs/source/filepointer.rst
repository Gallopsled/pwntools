.. testsetup:: *

   from pwnlib.filepointer import *
   from pwnlib.filepointer import _update_var
   from pwnlib.util.packing import flat

:mod:`pwnlib.filepointer` --- `FILE*` structure exploitation
============================================================

.. note::

   This module provides glibc ``_IO_FILE`` structures (also aliased under
   :mod:`pwnlib.libc.glibc`). For musl libc ``FILE`` structures, see
   :mod:`pwnlib.libc.musl`.

.. automodule:: pwnlib.filepointer
   :members:
