"""Android system functions that ARMport supplies as 32-bit code (native/sr_guest_libc).

Most system functions cross into 64-bit Android. The ones here are easier or safer
as ordinary ARM code: pure functions, functions made of others that already cross,
and calls an app cannot use. A build gets only the functions its libraries lack.
"""

from __future__ import annotations

from collections.abc import Sequence

from .sr_boundary import BoundaryImage, survey_boundary_imports

GUEST_LIBC = "libc32.so"
# Functions sharing state: a game that needs one of them gets its whole family from here.
FAMILIES = (
    frozenset("environ getenv setenv unsetenv clearenv".split()),
    frozenset("mmap munmap mremap mprotect madvise msync".split()),
    frozenset("__pthread_cleanup_push __pthread_cleanup_pop".split()),
    frozenset("SHA1Init SHA1Update SHA1Final".split()),
)
PROVIDED = frozenset().union(*FAMILIES) | frozenset("""
    __android_log_vprint __fpclassifyf __get_h_errno asprintf atexit atol atoll bsearch clock clock_getres
    deflateInit_ div execl execlp execv execve execvp fgetpos fork fscanf fsetpos gai_strerror getcwd
    getdtablesize getgrgid getgrnam getpwnam getresuid getrusage inet_ntop inet_pton inflateInit_
    iswcntrl iswgraph iswlower iswprint iswpunct ldiv mkstemp nanosleep pclose perror popen prctl
    pthread_attr_setschedparam pthread_attr_setschedpolicy pthread_equal pthread_getschedparam
    pthread_setschedparam pthread_sigmask sendfile setitimer setresuid sleep strndup strtoull system
    tkill vasprintf vfork vprintf wait waitpid
""".split())


def with_families(names: set[str], imported: set[str]) -> set[str]:
    """``names`` and every function of the same families that a library imports."""

    return names | {name for family in FAMILIES if family & names for name in family & imported}


def required_functions(images: Sequence[BoundaryImage]) -> tuple[list[str], list[str]]:
    """The functions to build for ``images``, and those nothing provides."""

    records = survey_boundary_imports(images)["records"]
    missing = {row["symbol"] for row in records if row["category"] == "UNDECLARED"}
    # Another library's own definition wins over this one.
    open_imports = {row["symbol"] for row in records if row["category"] != "G2G"}
    return sorted(with_families(missing & PROVIDED, open_imports)), sorted(missing - PROVIDED)
