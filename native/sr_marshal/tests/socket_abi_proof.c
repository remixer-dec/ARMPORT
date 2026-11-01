/* Unchanged official Android headers, compiled in both actual ABI views. */
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/un.h>
_Static_assert(sizeof(socklen_t)==4,"socket length width");
_Static_assert(sizeof(sa_family_t)==2,"address family width");
_Static_assert(sizeof(size_t)==sizeof(void*),"size width");
_Static_assert(sizeof(ssize_t)==sizeof(void*),"signed size width");
_Static_assert(sizeof(struct sockaddr)==16,"address prefix size");
_Static_assert(offsetof(struct sockaddr,sa_data)==2,"address prefix offset");
_Static_assert(sizeof(struct sockaddr_in)==16,"IPv4 size");
_Static_assert(offsetof(struct sockaddr_in,sin_port)==2,"IPv4 port");
_Static_assert(offsetof(struct sockaddr_in,sin_addr)==4,"IPv4 address");
_Static_assert(sizeof(struct sockaddr_in6)==28,"IPv6 size");
_Static_assert(offsetof(struct sockaddr_in6,sin6_port)==2,"IPv6 port");
_Static_assert(offsetof(struct sockaddr_in6,sin6_flowinfo)==4,"IPv6 flow");
_Static_assert(offsetof(struct sockaddr_in6,sin6_addr)==8,"IPv6 address");
_Static_assert(offsetof(struct sockaddr_in6,sin6_scope_id)==24,"IPv6 scope");
_Static_assert(sizeof(struct sockaddr_un)==110,"Unix address size");
_Static_assert(offsetof(struct sockaddr_un,sun_path)==2,"Unix byte path");
_Static_assert(sizeof(struct sockaddr_storage)==128,"address storage size");
_Static_assert(AF_UNIX==1 && AF_INET==2 && AF_INET6==10,"address family values");
_Static_assert(MSG_PEEK==2 && MSG_TRUNC==0x20 && MSG_DONTWAIT==0x40 &&
               MSG_NOSIGNAL==0x4000,"tested Linux/Bionic flag values");
