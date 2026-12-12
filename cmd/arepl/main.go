// Command arepl ports the original's local_repl script: it makes a few
// wishes and grants them from a REPL on this process's stdin/stdout. Each
// line typed is run as a shell command on the local thread; the REPL ends
// when a line's output converts to the wished type (a number for the
// number wish, text for the others).
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"integration/rsyscall"
	"integration/rsyscall/wish"
)

// shellEval runs each line as a shell command on the local thread and
// returns its output.
func shellEval(line string, _ map[string]any) (string, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", fmt.Errorf("empty line")
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer pr.Close()
	// The command's fd 3 is the pipe's write end: >&3 in shell form.
	// InheritFD, not NewFD: the handle borrows os.Pipe's descriptor, and
	// inherited handles carry no GC finalizer that would close it.
	// InShellForm must NOT be applied — it would flatten this already
	// shell-formed command into a second sh that runs "/bin/sh" as a
	// script (an interactive shell) instead of the intended -c line.
	cmd := rsyscall.Command{
		Path: "/bin/sh",
		Args: []string{"-c", line + " >&3"},
		Fds:  []*rsyscall.FileDescriptor{rsyscall.LocalThread.InheritFD(int(pw.Fd()))},
	}
	if err := rsyscall.LocalThread.Run(cmd); err != nil {
		pw.Close()
		return "", err
	}
	// The command exited and was the only writer: close our write end
	// first, or the read loop below never sees EOF.
	pw.Close()
	var out strings.Builder
	tmp := make([]byte, 4096)
	for {
		n, err := pr.Read(tmp)
		out.Write(tmp[:n])
		if err != nil || n == 0 {
			break
		}
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

func main() {
	// First call in main, per rsyscall.ServeIfServer's contract: this
	// binary clones threads, so re-exec'd copies with RSYSCALL_SERVER=1
	// become servers instead of re-running this main (which would fork
	// again — a stack of processes).
	rsyscall.ServeIfServer()
	ctx := context.Background()
	genie, err := wish.NewConsoleGenie(rsyscall.LocalThread, shellEval)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer genie.Close()
	ctx = wish.WithGranter(ctx, genie)

	games, err := wish.WishFor[string](ctx, "i wish you would tell me ur favorite games right now!!!")
	if err == nil {
		for _, g := range strings.Split(games, ",") {
			fmt.Printf("%s is fun\n", strings.TrimSpace(g))
		}
	}
	number, err := wish.WishFor[int](ctx, "i wish you would tell me a number!!!")
	if err == nil {
		fmt.Printf("You chose the number %d\n", number)
	}
	flavor, err := wish.WishFor[string](ctx, "Sorry for being so rude, spirit. Could you tell me your favorite flavor of pie?")
	if err == nil {
		fmt.Printf("A tasty %s pie.\n", flavor)
	}
	fmt.Println("Bye spirit! See you later!")
}
