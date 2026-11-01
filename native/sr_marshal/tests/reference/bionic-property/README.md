The selected function bodies in `system_properties.inc` are unchanged from
Android11 Bionic [libc/system_properties/system_properties.cpp](https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/system_properties/system_properties.cpp):
`ReadMutablePropertyValue`, `Read` and `Get`. `system_property_api.inc` retains
the unchanged public wrapper from
[libc/bionic/system_property_api.cpp](https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/system_property_api.cpp).
The original BSD notices remain. Full downloaded files are retained in the
android-property-20261028-v1 run.

`provider.cpp` supplies only the host environment: fixture property records,
lookup, atomic loads/fences, dirty backup storage and a logging shim. Tests vary
records across every legacy value length and missing/dirty/read-only/legacy-long
shapes; Bionic owns the actual return length, NUL and copying decisions. The
provider is private to native tests. It does not qualify Android property area
initialization, service permissions, SELinux, concurrent writers or device state.
