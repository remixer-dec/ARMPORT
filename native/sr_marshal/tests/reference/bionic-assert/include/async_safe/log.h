/* Only the fatal logging boundary is substituted in the source oracle. */
#ifdef __cplusplus
extern "C" {
#endif
void async_safe_fatal(const char *, ...) __attribute__((noreturn, format(printf,1,2)));
#ifdef __cplusplus
}
#endif
