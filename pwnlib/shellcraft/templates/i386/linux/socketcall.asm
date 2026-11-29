<% from pwnlib.shellcraft import pretty %>
<% from pwnlib.shellcraft.i386 import push %>
<% from pwnlib.shellcraft.i386.linux import syscall %>

<%page args="socketcall, *args"/>
<%docstring>
Invokes a socket call (e.g. socket, send, recv, shutdown)

The arguments of the socket call are pushed onto the stack in reverse
order, and a pointer to them is passed to the ``socketcall`` syscall.

Arguments:
    socketcall(int): The socket call to make, e.g. ``SYS_socketcall_listen``
    args: The arguments of that socket call.  Any number may be given,
        e.g. ``sockfd, backlog`` for ``listen``.

Example:

    >>> print(shellcraft.i386.linux.socketcall('SYS_socketcall_listen', 'eax', 1).rstrip())
        /* socketcall('SYS_socketcall_listen', 'eax', 1) */
        /* push 1 */
        push 1
        push eax
        /* call socketcall('SYS_socketcall_listen', 'esp') */
        push SYS_socketcall /* 0x66 */
        pop eax
        push SYS_socketcall_listen /* 4 */
        pop ebx
        mov ecx, esp
        int 0x80
    >>> assembly  = shellcraft.i386.linux.socket()
    >>> assembly += shellcraft.i386.linux.socketcall('SYS_socketcall_listen', 'eax', 1)
    >>> assembly += shellcraft.i386.linux.exit('eax')
    >>> run_assembly(assembly).poll(True)
    0
</%docstring>

    /* socketcall(${', '.join(pretty(arg, False) for arg in (socketcall,) + args)}) */
%for arg in reversed(args):
    ${push(arg)}
%endfor
    ${syscall('SYS_socketcall', socketcall, 'esp')}
