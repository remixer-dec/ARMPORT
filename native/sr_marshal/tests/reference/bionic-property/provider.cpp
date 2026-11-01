// Test-only host environment. Included Android11 function bodies stay unchanged.
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>

using std::atomic_thread_fence;
using std::memory_order_acquire;
using std::memory_order_relaxed;
#define PROP_VALUE_MAX 92
#define PROP_NAME_MAX 32
#define ANDROID_LOG_ERROR 6
#define SERIAL_VALUE_LEN(serial) ((serial) >> 24)
#define SERIAL_DIRTY(serial) ((serial) & 1)
#define __predict_false(value) (value)
#define __predict_true(value) (value)
template <typename T> static T load_const_atomic(const std::atomic<T> *p, std::memory_order order) {
    return p->load(order);
}
struct prop_info {
    std::atomic<uint32_t> serial{0};
    char value[PROP_VALUE_MAX]{};
    const char *name="";
    bool legacy_long=false;
    char full_value[192]{};
    bool is_long() const { return legacy_long; }
    const char *long_value() const { return full_value; }
};
struct PropertyFixture {
    std::string name;
    prop_info info;
    char backup[PROP_VALUE_MAX]{};
    bool found=false;
};
static thread_local PropertyFixture fixture;
class prop_area {
public:
    const char *dirty_backup_area() { return fixture.backup; }
};
class Contexts {
    prop_area area;
public:
    prop_area *GetPropAreaForName(const char *) { return &area; }
};
static Contexts contexts;
class SystemProperties {
    Contexts *contexts_=&contexts;
public:
    const prop_info *Find(const char *name) {
        return fixture.found && fixture.name==name ? &fixture.info : nullptr;
    }
    uint32_t ReadMutablePropertyValue(const prop_info *,char *);
    int Read(const prop_info *,char *,char *);
    int Get(const char *,char *);
};
static bool is_read_only(const char *name) { return !strncmp(name,"ro.",3); }
static int async_safe_format_log(int,const char *,const char *,...) { return 0; }
static size_t sr_property_strlcpy(char *to,const char *from,size_t size) {
    size_t length=strlen(from);
    if(size) { size_t copied=length<size-1?length:size-1;memcpy(to,from,copied);to[copied]=0; }
    return length;
}
#define strlcpy sr_property_strlcpy
#include "system_properties.inc"
#undef strlcpy
static SystemProperties system_properties;
extern "C" int __system_property_get(const char *,char *);
#include "system_property_api.inc"

// Flags: 1=missing, 2=dirty snapshot, 4=legacy long read-only record. This
// configures source records only; return lengths/copy behavior come from Bionic.
extern "C" void sr_property_fixture_set(const char *name,const char *value,unsigned length,unsigned flags) {
    assert(length<PROP_VALUE_MAX && value[length]==0 && strlen(value)==length);
    fixture.name=name;fixture.found=!(flags&1);
    fixture.info.name=fixture.name.c_str();fixture.info.legacy_long=flags&4;
    memset(fixture.info.value,0,sizeof(fixture.info.value));
    memcpy(fixture.info.value,value,length+1);memcpy(fixture.backup,value,length+1);
    if(flags&2) memset(fixture.info.value,0xab,sizeof(fixture.info.value));
    memset(fixture.info.full_value,'L',sizeof(fixture.info.full_value)-1);
    fixture.info.full_value[sizeof(fixture.info.full_value)-1]=0;
    fixture.info.serial.store((length<<24)|((flags&2)?1:0),memory_order_relaxed);
}
