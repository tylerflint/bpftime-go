// cgo.cpp - C wrapper implementation calling bpftime C++ API
// This file is compiled as C++ but exports a pure C interface.
//
// Instead of including bpftime_shm.hpp (which requires Boost), we declare
// the bpftime types and functions inline. This allows us to bundle only
// libbpftime.a without any header dependencies.

#include "cgo_linux.h"
#include <cstring>
#include <cerrno>
#include <cstdint>

// ============================================================================
// Forward declarations of bpftime types and functions
// These match the definitions in bpftime_shm.hpp but avoid pulling in Boost
// ============================================================================

// Forward declaration of ebpf_inst (defined in ebpf headers)
extern "C" {
struct ebpf_inst;
}

namespace bpftime {

// Map attributes - matches bpftime::bpf_map_attr
struct bpf_map_attr {
    int type = 0;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_ents = 0;
    uint64_t flags = 0;
    uint32_t ifindex = 0;
    uint32_t btf_vmlinux_value_type_id = 0;
    uint32_t btf_id = 0;
    uint32_t btf_key_type_id = 0;
    uint32_t btf_value_type_id = 0;
    uint64_t map_extra = 0;
    uint32_t kernel_bpf_map_id = 0;
    uint32_t gpu_thread_count = 1000;
};

// Shared memory open modes - matches bpftime::shm_open_type
enum class shm_open_type {
    SHM_REMOVE_AND_CREATE,
    SHM_OPEN_ONLY,
    SHM_NO_CREATE,
    SHM_CREATE_OR_OPEN,
};

// Map types - matches bpftime::bpf_map_type (subset we need)
enum class bpf_map_type {
    BPF_MAP_TYPE_UNSPEC,
    BPF_MAP_TYPE_HASH,
    BPF_MAP_TYPE_ARRAY,
    BPF_MAP_TYPE_PROG_ARRAY,
    BPF_MAP_TYPE_PERF_EVENT_ARRAY,
    BPF_MAP_TYPE_PERCPU_HASH,
    BPF_MAP_TYPE_PERCPU_ARRAY,
    BPF_MAP_TYPE_STACK_TRACE,
    BPF_MAP_TYPE_CGROUP_ARRAY,
    BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_LRU_PERCPU_HASH,
    BPF_MAP_TYPE_LPM_TRIE,
    BPF_MAP_TYPE_ARRAY_OF_MAPS,
    BPF_MAP_TYPE_HASH_OF_MAPS,
    BPF_MAP_TYPE_DEVMAP,
    BPF_MAP_TYPE_SOCKMAP,
    BPF_MAP_TYPE_CPUMAP,
    BPF_MAP_TYPE_XSKMAP,
    BPF_MAP_TYPE_SOCKHASH,
    BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED,
    BPF_MAP_TYPE_CGROUP_STORAGE = BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED,
    BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
    BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE,
    BPF_MAP_TYPE_QUEUE,
    BPF_MAP_TYPE_STACK,
    BPF_MAP_TYPE_SK_STORAGE,
    BPF_MAP_TYPE_DEVMAP_HASH,
    BPF_MAP_TYPE_STRUCT_OPS,
    BPF_MAP_TYPE_RINGBUF,
    // ... additional types omitted, we only need the enum for the int cast
};

} // namespace bpftime

// ============================================================================
// Extern "C" function declarations from bpftime
// These are the actual functions we call from libbpftime.a
// ============================================================================

extern "C" {
// Lifecycle
void bpftime_initialize_global_shm(bpftime::shm_open_type type);
void bpftime_destroy_global_shm();
void bpftime_remove_global_shm();

// Maps
int bpftime_maps_create(int fd, const char *name, bpftime::bpf_map_attr attr);
const void *bpftime_map_lookup_elem(int fd, const void *key);
long bpftime_map_update_elem(int fd, const void *key, const void *value, uint64_t flags);
long bpftime_map_delete_elem(int fd, const void *key);
int bpftime_map_get_next_key(int fd, const void *key, void *next_key);
int bpftime_map_get_info(int fd, bpftime::bpf_map_attr *out_attr,
                         const char **out_name, bpftime::bpf_map_type *type);
int bpftime_is_ringbuf_map(int fd);
int bpftime_is_map_fd(int fd);

// Programs
int bpftime_progs_create(int fd, const ebpf_inst *insn, size_t insn_cnt,
                         const char *prog_name, int prog_type);
int bpftime_is_prog_fd(int fd);

// Probes/Tracepoints
int bpftime_uprobe_create(int fd, int pid, const char *name, uint64_t offset,
                          bool retprobe, size_t ref_ctr_off);
int bpftime_kprobe_create(int fd, const char *func_name, uint64_t addr,
                          bool retprobe, size_t ref_ctr_off);
int bpftime_tracepoint_create(int fd, int pid, int32_t tp_id);

// Perf events
int bpftime_attach_perf_to_bpf(int perf_fd, int bpf_fd);
int bpftime_attach_perf_to_bpf_with_cookie(int perf_fd, int bpf_fd, uint64_t cookie);
int bpftime_perf_event_enable(int fd);
int bpftime_perf_event_disable(int fd);
int bpftime_is_perf_event_fd(int fd);

// Ring buffer
int bpftime_poll_from_ringbuf(int rb_fd, void *ctx, int (*cb)(void *, void *, size_t));

// Utility
void bpftime_close(int fd);
}

// ============================================================================
// CGO wrapper implementation
// ============================================================================

// Thread-local error storage
static __thread int last_error = 0;

static void set_error(int err) {
    last_error = err;
}

int bpftime_cgo_get_error(void) {
    return last_error;
}

// === Lifecycle Functions ===

int bpftime_cgo_init(bpftime_cgo_shm_mode mode) {
    bpftime::shm_open_type shm_type;
    switch (mode) {
        case BPFTIME_SHM_REMOVE_AND_CREATE:
            shm_type = bpftime::shm_open_type::SHM_REMOVE_AND_CREATE;
            break;
        case BPFTIME_SHM_OPEN_ONLY:
            shm_type = bpftime::shm_open_type::SHM_OPEN_ONLY;
            break;
        case BPFTIME_SHM_NO_CREATE:
            shm_type = bpftime::shm_open_type::SHM_NO_CREATE;
            break;
        case BPFTIME_SHM_CREATE_OR_OPEN:
            shm_type = bpftime::shm_open_type::SHM_CREATE_OR_OPEN;
            break;
        default:
            set_error(EINVAL);
            return -EINVAL;
    }

    bpftime_initialize_global_shm(shm_type);
    return 0;
}

void bpftime_cgo_destroy(void) {
    bpftime_destroy_global_shm();
}

void bpftime_cgo_remove(void) {
    bpftime_remove_global_shm();
}

// === Map Functions ===

int bpftime_cgo_map_create(const char* name, bpftime_cgo_map_attr* attr) {
    if (!attr) {
        set_error(EINVAL);
        return -EINVAL;
    }

    bpftime::bpf_map_attr bpf_attr = {};
    bpf_attr.type = attr->type;
    bpf_attr.key_size = attr->key_size;
    bpf_attr.value_size = attr->value_size;
    bpf_attr.max_ents = attr->max_ents;
    bpf_attr.flags = attr->flags;

    int fd = bpftime_maps_create(-1, name, bpf_attr);
    if (fd < 0) {
        set_error(-fd);
    }
    return fd;
}

int bpftime_cgo_map_lookup(int fd, const void* key, void* value_out, uint32_t value_size) {
    const void* result = bpftime_map_lookup_elem(fd, key);
    if (!result) {
        set_error(ENOENT);
        return -ENOENT;
    }
    memcpy(value_out, result, value_size);
    return 0;
}

int bpftime_cgo_map_update(int fd, const void* key, const void* value, uint64_t flags) {
    long result = bpftime_map_update_elem(fd, key, value, flags);
    if (result < 0) {
        set_error((int)-result);
        return (int)result;
    }
    return 0;
}

int bpftime_cgo_map_delete(int fd, const void* key) {
    long result = bpftime_map_delete_elem(fd, key);
    if (result < 0) {
        set_error((int)-result);
        return (int)result;
    }
    return 0;
}

int bpftime_cgo_map_get_next_key(int fd, const void* key, void* next_key) {
    int result = bpftime_map_get_next_key(fd, key, next_key);
    if (result < 0) {
        set_error(-result);
    }
    return result;
}

int bpftime_cgo_map_get_info(int fd, bpftime_cgo_map_info* info_out) {
    if (!info_out) {
        set_error(EINVAL);
        return -EINVAL;
    }

    bpftime::bpf_map_attr attr;
    const char* name = NULL;
    bpftime::bpf_map_type type;

    int result = bpftime_map_get_info(fd, &attr, &name, &type);
    if (result < 0) {
        set_error(-result);
        return result;
    }

    info_out->type = static_cast<int>(type);
    info_out->key_size = attr.key_size;
    info_out->value_size = attr.value_size;
    info_out->max_ents = attr.max_ents;
    info_out->flags = attr.flags;

    memset(info_out->name, 0, sizeof(info_out->name));
    if (name) {
        strncpy(info_out->name, name, sizeof(info_out->name) - 1);
    }

    return 0;
}

int bpftime_cgo_is_ringbuf(int fd) {
    return bpftime_is_ringbuf_map(fd);
}

int bpftime_cgo_is_map_fd(int fd) {
    return bpftime_is_map_fd(fd);
}

// === Program Functions ===

int bpftime_cgo_prog_load(const char* name, const bpftime_cgo_ebpf_inst* insns,
                          size_t insn_cnt, int prog_type) {
    // Cast our instruction type to ebpf_inst - they have the same layout
    // Note: bpftime_cgo_ebpf_inst packs dst_reg and src_reg differently,
    // but the ebpf_inst struct uses bitfields in the same byte layout
    const struct ebpf_inst* ebpf_insns = (const struct ebpf_inst*)insns;

    int fd = bpftime_progs_create(-1, ebpf_insns, insn_cnt, name, prog_type);
    if (fd < 0) {
        set_error(-fd);
    }
    return fd;
}

int bpftime_cgo_is_prog_fd(int fd) {
    return bpftime_is_prog_fd(fd);
}

// === Attach Functions ===

int bpftime_cgo_uprobe_create(int pid, const char* path, uint64_t offset,
                              int retprobe, size_t ref_ctr_off) {
    int fd = bpftime_uprobe_create(-1, pid, path, offset, retprobe != 0, ref_ctr_off);
    if (fd < 0) {
        set_error(-fd);
    }
    return fd;
}

int bpftime_cgo_kprobe_create(const char* func_name, uint64_t addr,
                              int retprobe, size_t ref_ctr_off) {
    int fd = bpftime_kprobe_create(-1, func_name, addr, retprobe != 0, ref_ctr_off);
    if (fd < 0) {
        set_error(-fd);
    }
    return fd;
}

int bpftime_cgo_tracepoint_create(int pid, int32_t tp_id) {
    int fd = bpftime_tracepoint_create(-1, pid, tp_id);
    if (fd < 0) {
        set_error(-fd);
    }
    return fd;
}

int bpftime_cgo_attach_perf_to_bpf(int perf_fd, int bpf_fd) {
    int result = bpftime_attach_perf_to_bpf(perf_fd, bpf_fd);
    if (result < 0) {
        set_error(-result);
    }
    return result;
}

int bpftime_cgo_attach_perf_to_bpf_with_cookie(int perf_fd, int bpf_fd, uint64_t cookie) {
    int result = bpftime_attach_perf_to_bpf_with_cookie(perf_fd, bpf_fd, cookie);
    if (result < 0) {
        set_error(-result);
    }
    return result;
}

int bpftime_cgo_perf_enable(int fd) {
    int result = bpftime_perf_event_enable(fd);
    if (result < 0) {
        set_error(-result);
    }
    return result;
}

int bpftime_cgo_perf_disable(int fd) {
    int result = bpftime_perf_event_disable(fd);
    if (result < 0) {
        set_error(-result);
    }
    return result;
}

int bpftime_cgo_is_perf_event_fd(int fd) {
    return bpftime_is_perf_event_fd(fd);
}

// === Ring Buffer Functions ===

int bpftime_cgo_ringbuf_poll(int fd, void* ctx, bpftime_cgo_ringbuf_cb cb) {
    return bpftime_poll_from_ringbuf(fd, ctx, cb);
}

// === Utility Functions ===

void bpftime_cgo_close(int fd) {
    bpftime_close(fd);
}
