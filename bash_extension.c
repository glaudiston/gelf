/* gelf.c — minimal bash loadable builtin to exec an ELF without a subshell
 *
 * Build (Ubuntu/Debian with bash-dev headers):
 *   gcc -shared -fPIC -o gelf.so gelf.c \
 *       -I/usr/include/bash/builtins \
 *       -I/usr/include/bash/include \
 *       -I/usr/include/bash \
 *       -L/usr/lib/bash
 *
 * Load:
 *   enable -f ./gelf.so gelf
 *
 * Use:
 *   gelf /path/to/binary [args...]
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

#define EX_OSERROR 127
#include <loadables.h>   /* pulls in command.h, builtins.h, shell.h */
extern char **make_builtin_argv (WORD_LIST *, int *);
#include <bash/command.h>

int gelf_builtin (WORD_LIST *list)
{
	int argc, status;
	pid_t pid;
	char **argv;

	/* Convert WORD_LIST → argv (standard bash helper) */
	argv = make_builtin_argv (list, &argc);

	/* argv[0] is the builtin name; the real binary is argv[1] */
	if (argc < 2) {
		builtin_usage ();
		xfree (argv);
		return EX_USAGE;
	}

	pid = fork ();
	if (pid == -1) {
		perror ("gelf: fork");
		xfree (argv);
		return EX_OSERROR;
	}

	if (pid == 0) {
		/* child: exec the target binary directly — no subshell */
		execv (argv[1], &argv[1]);
		/* only reached on error */
		perror ("gelf: execv");
		_exit (127);
	}

	/* parent: wait and propagate exit status */
	if (waitpid (pid, &status, 0) == -1) {
		perror ("gelf: waitpid");
		xfree (argv);
		return EX_OSERROR;
	}

	xfree (argv);

	if (WIFEXITED (status))
		return WEXITSTATUS (status);
	if (WIFSIGNALED (status))
		return 128 + WTERMSIG (status);

	return EX_OSERROR;
}

/* Optional: hook called on load (return 1 on success) */
int gelf_builtin_load (char *name)
{
	printf("gelf loaded!");
	return 1;
}

/* Optional: hook called on unload */
void gelf_builtin_unload (char *name)
{
	printf("gelf unloaded!");
	/* nothing to clean up */
}

char *gelf_doc[] = {
	"ELFRUN BINARY [ARG...]\n",
	"Execute BINARY directly via fork/execv, bypassing subshell creation.",
	(char *)NULL
};

struct builtin gelf_struct = {
	"gelf",              /* builtin name */
	gelf_builtin,        /* function implementing the builtin */
	BUILTIN_ENABLED,       /* initial flags */
	gelf_doc,            /* help text */
	"gelf BINARY [ARG...]",  /* usage synopsis */
	0                      /* reserved */
};
