Gelf - What is this?
====================
This started as a playground for elf related stuff. I created a bash script to generate a tiny working elf file. Just using bash. Useless for anything else than learn how elf files work. But as it grows up started to look like a compiler. Then I started to define my own source file syntax. Maybe some day I can call it my own programming language. For now it is just a prototype.

In early tests it did work on native linux `x86_64` and in a `aarch64`(osx, using ubuntu within docker container). Currently it is only working on `x86_64`. I pretend to update the `aarch64` latter. But first I want to bootstrap it in `x86_64` without using bash anymore.

If you want to play with it clone the repo and try the `make check`. it will run the tests defined in `tests.sh` and output the binary and temp build files on the `test` directory.


ELF
===
Executable and Linkable Format(ELF) are the format used in all linux executables and libraries.

This repo is my try to write them from scratch. For fun and learning.

Debugging
=========
I did created a very simple debugger. Look at makefile. And you can use gdb to debug the execution. Here some tips
* Use objdump -x to get the start address
put a break point at the start address:
* `br *0x010078`
* use si to step each instruction
* you can move the program counter to read any virtual address by using:
* `set $pc=0x00010168`
Print string at some address:
```
(gdb) p/x ($rdi)
$33 = 0x1013e
(gdb) x/s 0x1013e
0x1013e:        "sample-code.gg"
```
* `argc` is `$rsp`
```
(gdb) print *((int*)$rsp)
```
* when not in first backtrace, after a call like functions or procedures `argv` is `$rsp + 8`
```
(gdb) print *((char**)($rsp + 8))
```
after copy to a mem address `(mov %rsp, *0x000100b6; # 48892425b6000100)`
```
(gdb) p *(void**)(*(void**)0x0100b6+8)
$43 = (void *) 0x3
(gdb) p *(char**)(*(void**)0x0100b6+16)
$44 = 0x7fffffffe6ff "/home/glaudiston/src/gelf/tests/test_arg_count.elf"
(gdb) p *(char**)(*(void**)0x0100b6+24)
$45 = 0x7fffffffe732 "abc"
(gdb) p *(char**)(*(void**)0x0100b6+32)
$46 = 0x7fffffffe736 "def"
```

References
==========
There is some refs on the code. Read it.
```
https://www.muppetlabs.com/~breadbox/software/tiny/teensy.html
https://anee.me/reversing-an-elf-from-the-ground-up-4fe1ec31db4a
https://reverseengineering.stackexchange.com/questions/1992/what-is-plt-got/1993#1993?newreg=360ad3611f2041ed84fa064d413f5de1
https://www.technovelty.org/linux/plt-and-got-the-key-to-code-sharing-and-dynamic-libraries.html
```

# What should be a nice language
Maybe someday this can be a new lang... then here I go with some notes about it
- profiling/telemetry oriented
- debugging oriented
- binary updatable at real time
- high level user friendly interface
- allowing automation / text mode control
- portable, but what if emulated in any env ?
- what if a language can detect the target algorithm and suggest the best one ?
- we should encorage functional approach but allow low level breakdown... also even if the code is functional the build should get the to raw inline code to have performance boost instead of abstracted functions copied to bytecode.
- what if the language compile process have some test hash to ensure we don't re-run succeed tests for isolated functions that was already tested with the same tests and same arch in past and pass... so we can save a lot in build process.. same for build... not just a simple cache, but a smart cache
- what if each func arg auto generates a custom type to it, limited to the scope of this function? it can enforce that contract readability and type assert. or only accept one custom argument type for a function what is limited to that scope;
- Generics support but it needs a template of that generics ... so the func will be full of noise ...

## Design direction (future / backlog)
These are north-star concepts for after the bootstrap, NOT current behavior. Nothing here is implemented yet:
- Keep gelf as a low-level "raw translator" layer, and build the high-level typing tooling (IDE / vim plugins / linters) ON TOP of it, consuming the type metadata gelf emits. Best of both worlds: no type magic inside gelf itself.
- A TLV (Type-Length-Value) data model: carry a type tag (1 byte) and a length prefix with the data, so sizes are explicit. This prevents buffer overflows and enables type-driven sizing.
- Type descriptors for custom types: an index into a type table where an entry can hold a pointer to a descriptor struct (RTTI-style), so custom types are self-describing. Predefined types keep a fast integer-tag path.

ASM
===
To discover bytecode one good way is create an asm file with the instruction, compile it and use ld with the --oformat binary:
```
echo "mov %r8, %r10" | as -al -o /dev/null -
GAS LISTING  			page 1


   1 0000 4D89C2   	mov %r8,%r10
```
to disasm a bytecode to the asm instruction:
```
echo -ne "4889c2" | xxd --ps -r | ndisasm -b 64 -
00000000  4889C2            mov rdx,rax
```

Language quick reference
========================
A few core tokens, taken from the samples in `samples/`. The full spec notes live in `samples/language-spec.gg` (work in progress).

- `:` define a variable, constant or function, e.g. `:	v	42` or `:	fibonacci	{ ... }`
- `!` call a function or a syscall, e.g. `!	sys_exit	ok` or `!	fibonacci	a	b	c`
- `^` return symbol: `^ value` returns a value, bare `^` (or `ret`) just returns. `ret` still works as the old name.
- `?=` conditional prefix (stage 1): `?= <cond> <action>` runs the single-line action only when the test symbol `<cond>` is true, e.g. `?=	done	^	text` returns `text` only when `done` holds. Multi-line blocks are not supported yet.
- `[]` call marker inside a definition, e.g. `:	próximo	[]	fibonacci	último	fib	limite`
- `@N` raw argument reference inside a function body, e.g. `:	anterior	@1` (first argument)
- `sys.write` / `sys.exit` are the canonical syscall names (dot notation). The old underscore forms `sys_write` / `sys_exit` still work as aliases. Dispatch is in `do_call.sh`.
- Internally every symbol has a type (see `types.sh`): `HARD_CODED=0`, `STATIC=1`, `DYNAMIC=2` (integers), `DYNAMIC_ARGUMENT=3` (args that are pointers to data), `DYNAMIC_STRING=4`, `ARRAY=5`, `REGISTER=6`, `PROCEDURE=7`, `SYSCALL=8`.

Current test status
===================
The suite (`./tests.sh`, run via `make check`) currently reports **50 passed / 2 failed**.

Summary of what is covered: syscalls (`sys_exit`, `sys_write`), hello world, exec with/without args and stdout capture, functions and recursion (including `test_recursive_exec_fib`), loops, conditions, string/number conversion (`i2s`, `s2i`, `numeric_str`, `ilog10`), static and dynamic symbol concatenation, virtual/text file reads, arch tests for add/cmp/mov/mul/sub, and a few multi-subtest cases.

The 2 failures are known and blocked, not random:
- `test_read_line`: SIGSEGV (rc=139). An argument-size ABI bug in `osabi/Linux/get_arg.sh` (`detect_argsize` for typed function arguments).
- `test_bootstrap`: timeout. The user's in-progress bootstrap (rewriting gelf in gelf).

Some test functions have multiple subtests, so the pass count is higher than the number of test functions.
