Package rsyscall gives you threads under programmatic control: syscalls issued on a thread run in its context, threads clone into child threads, and exec replaces a thread with the exec'd program, which can then be monitored.

LocalThread runs syscalls in this process. Cloned threads are backed by a forked child process serving syscalls over a command socket, so state like the working directory is per-thread and inherited over exec.

Commands exec'd on a thread can carry file descriptors, which the exec'd program receives as file descriptors 3, 4, ...; this is how services are handed their listening sockets.
