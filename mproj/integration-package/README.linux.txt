========
Overview
========

Mproj is a binary translation system for GNU/Linux and Android which allows
unmodified 32-bit ARM programs to run on 64-bit only ARM processors. Mproj uses
a combination of run-time dynamic translation and ahead-of-time pre-translation
to achieve high performance in translated code.

This package contains an example integration for GNU/Linux.

The integration consists of the following functionality:
- Automatic translation of all 32-bit processes on the system. This is done by
  registering a binfmt_misc handler early in the boot process.
- A helper script for invoking the pre-translator and enabling/disabling Mproj.

You can try out Mproj's Linux integration with our reference image on AWS:
https://aws.amazon.com/marketplace/pp/B07TVVVMCY

============
Installation
============

Adding Mproj support to Linux is a simple process:

Step 1
------

Copy the contents of this package to the target machine.

Step 2
------

Run the install-mproj.sh script as a regular user with sudo privilege.

As part of this step, the script will compile and install a kernel module
that emulates certain 32-bit system calls. The source code of the kernel 
module is in the kernel-module directory. It requires a minimum kernel 
version of v5.6.

============
Simple usage
============

To run a program manually under Mproj simply add "mproj_translator" before
the command:

mproj_translator <command> <args>...

You can check whether a process is running under Mproj by checking the value of
the /proc/<pid>/exe symlink. Translated processes will have that symlink
pointing to /usr/local/bin/mproj_translator.

=================
System-wide usage
=================

Mproj is set up in binfmt_misc by the install script, which causes all 32-bit
binaries to be automatically executed under. However you can use the "mproj"
script to manually enable/disable system-wide Mproj translation.

To enable Mproj system-wide:
sudo mproj enable

To disable Mproj system-wide:
sudo mproj disable

To see whether Mproj is enabled system-wide:
mproj status

Note: This is a system-wide setting which also applies to chroots and
containers.

===============
Pre-translation
===============

Pre-translation works by creating a .mproj file for a corresponding 32-bit ELF
executable or shared library. For example the following commands will create
"hello.mproj" in the same directory as the "hello" executable:

cd hello
mproj pretranslate ./hello

Alternatively, all ELF binaries in a directory can be pre-translated using the
"mproj pretranslate_dir <DIR>" command.

==========
Core dumps
==========

When a translated process crashes, the kernel will generate a 64-bit core dump
if core dumps are enabled. This can be converted into a 32-bit core dump which
can be opened with gdb by using the mproj-coredump tool. There are 2 ways to use
this tool:

1. Use `mproj-coredump <native core dump> <output translated core dump>` to 
   directly translate a core dump.

2. Use `sysctl kernel.core_pattern="/path/to/mproj-coredump-pipe %I /path/to/core"`
   to automatically translate Mproj core dumps. Note that this method can be 
   slower and use more disk space since this method does not support sparse
   files. Only absolute paths are supported for core dumps. You can also pipe
   the core dump to another core dump processor by using this syntax:

   sysctl kernel.core_pattern="/path/to/mproj-coredump-pipe %I |/path/to/coredump_handler"

