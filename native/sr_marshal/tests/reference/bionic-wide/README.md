Unmodified Android 11 Bionic conversion sources, retained for independent Linux
validation of the Android UTF-8 provider and its four-byte LP32 state.

Source: https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/

- libc/bionic/{wchar.cpp,mbrtoc32.cpp,c32rtomb.cpp}
- libc/private/bionic_mbstate.h
- libc/upstream-openbsd/lib/libc/locale/mbrlen.c

provider.hpp supplies only host compilation declarations, an eight-byte state
with the Bionic sequence layout, and export aliases. It changes no conversion
algorithm. The fixture compares raw dispatch, generated importer calls and guest
PCS against direct calls to this provider, including state and source pointers.
The test provider is preloaded only for that native fixture process.
