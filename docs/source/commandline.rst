.. testsetup:: *

   from pwn import *
   old = context.defaults.copy()

.. testcleanup:: *

    context.defaults.copy = old

Command Line Tools
========================

pwntools comes with a handful of useful command-line utilities which serve as wrappers for some of the internal functionality.

If these tools do not appear to be installed, make sure that you have added ``~/.local/bin`` to your ``$PATH`` environment variable.

.. toctree::

.. doctest::
    :hide:

    ``phd`` must run without ``signal.SIGPIPE``, which Windows does not have.

    >>> import subprocess, sys
    >>> code = '''
    ... import signal
    ... vars(signal).pop('SIGPIPE', None)
    ... from pwnlib.commandline.main import main
    ... main()
    ... '''
    >>> cmd = [sys.executable, '-c', code, 'phd', '--color=never']
    >>> subprocess.check_output(cmd, input=b'ABCD').split()[:5]
    [b'00000000', b'41', b'42', b'43', b'44']

.. autoprogram:: pwnlib.commandline.main:parser
   :prog: pwn
