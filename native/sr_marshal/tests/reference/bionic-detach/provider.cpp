#include <pthread.h>
#include <cerrno>
#include <cstring>
#include "pthread_internal.h"
static pthread_internal_t record;
static bool exists;
static int join_error;
static unsigned joins;
extern "C" int sr_reference_pthread_detach(pthread_t);
extern "C" int sr_reference_pthread_join(pthread_t,void **);
#define pthread_detach sr_reference_pthread_detach
#define pthread_join sr_reference_pthread_join
#include "pthread_detach.cpp"
#undef pthread_join
#undef pthread_detach
pthread_internal_t* __pthread_internal_find(pthread_t token,const char *name) {
    return token==1 && exists && !std::strcmp(name,"pthread_detach") ? &record : nullptr;
}
extern "C" int sr_reference_pthread_join(pthread_t token,void **value) {
    if(token!=1 || value) return EINVAL;
    ++joins; return join_error;
}
extern "C" int sr_test_bionic_detach(unsigned state,int error,unsigned *next,unsigned *joined) {
    exists=state<4;join_error=error;joins=0;
    record.join_state.store(static_cast<ThreadJoinState>(state<4 ? state : 0));
    int result=sr_reference_pthread_detach(1);
    *next=record.join_state.load();*joined=joins;return result;
}
