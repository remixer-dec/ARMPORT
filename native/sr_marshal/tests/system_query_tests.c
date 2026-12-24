#include "contract_fixture.h"
#include <errno.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

CONTRACT_DECL(getifaddrs);CONTRACT_DECL(freeifaddrs);CONTRACT_DECL(getdomainname);CONTRACT_DECL(capget);
static const struct contract_call calls[] = {CONTRACT_CALL(GETIFADDRS, getifaddrs),
    CONTRACT_CALL(FREEIFADDRS, freeifaddrs), CONTRACT_CALL(GETDOMAINNAME, getdomainname),
    CONTRACT_CALL(CAPGET, capget)};
static uint8_t *memory;static struct sr_thread_context *context;
static const uint32_t output = 0x80004;

static uint32_t call(unsigned index, unsigned route, uint32_t a, uint32_t b, int error) {
    contract_put(memory + context->errno_slot_address, EDOM); errno = EBUSY;
    struct sr_marshal_frame f = {.window = memory, .context = context, .core = {a, b}, .guest_sp = 0x1230};
    contract_invoke(calls[index], route, &f);
    assert(!f.status && errno == EBUSY);
    assert(contract_word(memory + context->errno_slot_address) == (uint32_t)error);
    return f.result[0];
}

static void same_address(const struct sockaddr *host, uint32_t guest) {
    assert((host == NULL) == (guest == 0));
    if (host == NULL) return;
    const size_t size = host->sa_family == AF_INET ? 16 : host->sa_family == AF_INET6 ? 28 : 20;
    assert(!memcmp(host, memory + guest, size));
}

int sr_test_extra_contracts(uint8_t *bytes, size_t capacity, struct sr_thread_context *ctx) {
    memory = bytes; context = ctx; assert(capacity > output + 1024);
    unsigned interfaces = 0;
    for (unsigned route = 0; route < 3; ++route) {
        struct ifaddrs *host; assert(!getifaddrs(&host));
        assert(call(0, route, output, 0, EDOM) == 0);
        uint32_t head = contract_word(memory + output), at = head;
        for (const struct ifaddrs *item = host; item; item = item->ifa_next, ++interfaces) {
            assert(at);
            const uint8_t *record = memory + at;
            assert(!strcmp((char *)memory + contract_word(record + 4), item->ifa_name));
            assert(contract_word(record + 8) == item->ifa_flags && contract_word(record + 24) == 0);
            same_address(item->ifa_addr, contract_word(record + 12));
            same_address(item->ifa_netmask, contract_word(record + 16));
            same_address(item->ifa_dstaddr, contract_word(record + 20));
            at = contract_word(record);
        }
        assert(!at); freeifaddrs(host);
        call(1, route, head, 0, EDOM); call(1, route, 0, 0, EDOM);

        struct utsname system; assert(!uname(&system));
        assert(call(2, route, output, 65, EDOM) == 0 && !strcmp((char *)memory + output, system.domainname));
        assert(call(2, route, output, (uint32_t)strlen(system.domainname), EINVAL) == UINT32_MAX);

        struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct data[2]; assert(!syscall(SYS_capget, &header, data));
        memcpy(memory + output, &header, 8); memset(memory + output + 8, 0xa5, 24);
        assert(call(3, route, output, output + 8, EDOM) == 0 && !memcmp(memory + output + 8, data, 24));
        contract_put(memory + output, 1);
        assert(call(3, route, output, output + 8, EINVAL) == UINT32_MAX);
        assert(contract_word(memory + output) == _LINUX_CAPABILITY_VERSION_3);
    }
    assert(interfaces);
    puts("SYSTEM_QUERY decision=PASS");
    return 0;
}
