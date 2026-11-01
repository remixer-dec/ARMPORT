/* Host-only log sink: retain source formatting, stderr and real SIGABRT. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
void async_safe_fatal(const char *format, ...) {
    va_list args; va_start(args,format); vfprintf(stderr,format,args); va_end(args);
    fputc('\n',stderr); abort();
}
