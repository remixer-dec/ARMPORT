// Host check of the native payload ownership path; no Android execution.
#include "../../main/cpp/native_worker.cpp"
#include <cassert>

static void* viewed_bytes;
static jlong viewed_size;
static jobject JNICALL capture_buffer(JNIEnv*, void* bytes, jlong size) {
    viewed_bytes = bytes;
    viewed_size = size;
    return nullptr;
}

int main() {
    JNINativeInterface_ calls{};
    calls.NewDirectByteBuffer = capture_buffer;
    JNIEnv env{&calls};
    // ARM32 malloc may supply only 8-byte alignment. Mix sizes and keep
    // allocations live so an accidentally aligned first block cannot hide it.
    std::vector<PayloadBlock*> blocks;
    std::vector<void*> gaps;
    const size_t sizes[] = {1, 8, 16, 24, 48, 256, 4097};
    for (size_t index = 0; index < 4096; ++index) {
        gaps.push_back(malloc(1 + index % 63));
        PayloadBlock* block = allocate_payload(sizes[index % 7]);
        assert(block && reinterpret_cast<uintptr_t>(block) % alignof(PayloadBlock) == 0);
        assert(reinterpret_cast<uintptr_t>(block->data()) % 16 == 0);
        blocks.push_back(block);
    }
    for (auto* block : blocks)
        Java_com_armport_remote_worker_NativePayloadMemory_nativeFree(
            nullptr, nullptr, static_cast<jlong>(reinterpret_cast<uintptr_t>(block)));
    for (auto* gap : gaps) free(gap);
    PayloadBlock* input = allocate_payload(256);
    assert(input && input->output == nullptr);
    assert(reinterpret_cast<uintptr_t>(input->data()) % 16 == 0);
    memset(input->data(), 0x5a, 256);
    const auto inputHandle = static_cast<jlong>(reinterpret_cast<uintptr_t>(input));
    auto extent = Java_com_armport_remote_worker_NativePayloadMemory_nativeExtent(nullptr, nullptr, inputHandle);
    assert((static_cast<uint64_t>(extent) >> 32) == 256);
    assert((static_cast<uint64_t>(extent) & 0xffffffffU) == 256);
    Java_com_armport_remote_worker_NativePayloadMemory_nativeBuffer(&env, nullptr, inputHandle);
    assert(viewed_bytes == input->data() && viewed_size == 256);

    std::vector<uint8_t> received;
    received.reserve(65536);
    received.resize(201, 0x73);
    auto* original = received.data();
    const size_t capacity = received.capacity();
    PayloadBlock* output = allocate_payload(1);
    output->size = received.size();
    output->output = new std::vector<uint8_t>(std::move(received));
    assert(output->data() == original); // No second buffer/copy.
    const auto outputHandle = static_cast<jlong>(reinterpret_cast<uintptr_t>(output));
    extent = Java_com_armport_remote_worker_NativePayloadMemory_nativeExtent(nullptr, nullptr, outputHandle);
    assert((static_cast<uint64_t>(extent) >> 32) == capacity);
    assert((static_cast<uint64_t>(extent) & 0xffffffffU) == 201);
    Java_com_armport_remote_worker_NativePayloadMemory_nativeBuffer(&env, nullptr, outputHandle);
    assert(viewed_bytes == original && viewed_size == 201); // Never expose spare capacity.
    assert(output->data()[200] == 0x73 && input->data()[255] == 0x5a);
    Java_com_armport_remote_worker_NativePayloadMemory_nativeFree(nullptr, nullptr, outputHandle);
    Java_com_armport_remote_worker_NativePayloadMemory_nativeFree(nullptr, nullptr, inputHandle);
    assert(allocate_payload(0) == nullptr);
    assert(allocate_payload(kPayloadMaximumBytes + 1) == nullptr);
    puts("native_payload=PASS aligned_allocations=4096 inline=1 moved_buffer=1 capacity_accounting=1 direct_views=2 invalid_sizes=2");
}
