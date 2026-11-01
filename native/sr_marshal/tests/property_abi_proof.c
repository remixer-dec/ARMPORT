/* Compile against unchanged Android headers in both actual ARM ABI views. */
#include <sys/system_properties.h>
_Static_assert(PROP_VALUE_MAX==92,"public property output capacity");
_Static_assert(PROP_NAME_MAX==32,"deprecated property name constant");
_Static_assert(sizeof(int)==4,"property return width");
static int (*const property_signature)(const char *,char *) __attribute__((used)) =
    &__system_property_get;
