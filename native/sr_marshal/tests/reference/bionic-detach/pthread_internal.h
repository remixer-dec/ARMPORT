#pragma once
#include <atomic>
enum ThreadJoinState { THREAD_NOT_JOINED, THREAD_EXITED_NOT_JOINED, THREAD_JOINED, THREAD_DETACHED };
struct pthread_internal_t { std::atomic<ThreadJoinState> join_state; };
pthread_internal_t* __pthread_internal_find(pthread_t, const char*);
using std::atomic_compare_exchange_weak;
