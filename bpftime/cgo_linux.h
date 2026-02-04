// cgo.h - Pure C interface to bpftime C++ API for CGO consumption

#ifndef BPFTIME_CGO_H
#define BPFTIME_CGO_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// eBPF instruction structure - must match ebpf_inst layout exactly
typedef struct {
    uint8_t  code;        // opcode
    uint8_t  regs;        // dst_reg:4 | src_reg:4 packed (dst in low bits)
    int16_t  off;         // signed offset
    int32_t  imm;         // signed immediate constant
} bpftime_cgo_ebpf_inst;

// Map attributes for creation
typedef struct {
    int      type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_ents;
    uint64_t flags;
} bpftime_cgo_map_attr;

// Map info returned from queries
typedef struct {
    int      type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_ents;
    uint64_t flags;
    char     name[64];
} bpftime_cgo_map_info;

// Shared memory open modes
typedef enum {
    BPFTIME_SHM_REMOVE_AND_CREATE = 0,
    BPFTIME_SHM_OPEN_ONLY = 1,
    BPFTIME_SHM_NO_CREATE = 2,
    BPFTIME_SHM_CREATE_OR_OPEN = 3,
} bpftime_cgo_shm_mode;

// Event types for uprobes/kprobes
typedef enum {
    BPFTIME_EVENT_UPROBE = 6,
    BPFTIME_EVENT_URETPROBE = 7,
    BPFTIME_EVENT_KPROBE = 8,
    BPFTIME_EVENT_KRETPROBE = 9,
} bpftime_cgo_event_type;

// Ring buffer callback function type
typedef int (*bpftime_cgo_ringbuf_cb)(void* ctx, void* data, size_t len);

// === Lifecycle Functions ===

// Initialize the global shared memory
// Returns 0 on success, negative on error
int bpftime_cgo_init(bpftime_cgo_shm_mode mode);

// Destroy the global shared memory data structure
void bpftime_cgo_destroy(void);

// Remove the global shared memory from system
void bpftime_cgo_remove(void);

// === Map Functions ===

// Create a new BPF map
// Returns fd on success, negative on error
int bpftime_cgo_map_create(const char* name, bpftime_cgo_map_attr* attr);

// Lookup a value in a map
// Returns 0 on success, negative on error (including not found)
int bpftime_cgo_map_lookup(int fd, const void* key, void* value_out, uint32_t value_size);

// Update a value in a map
// Returns 0 on success, negative on error
int bpftime_cgo_map_update(int fd, const void* key, const void* value, uint64_t flags);

// Delete a key from a map
// Returns 0 on success, negative on error
int bpftime_cgo_map_delete(int fd, const void* key);

// Get the next key in a map
// If key is NULL, returns the first key
// Returns 0 on success, negative on error (including no more keys)
int bpftime_cgo_map_get_next_key(int fd, const void* key, void* next_key);

// Get map info
// Returns 0 on success, negative on error
int bpftime_cgo_map_get_info(int fd, bpftime_cgo_map_info* info_out);

// Check if fd is a ring buffer map
// Returns 1 if true, 0 if false
int bpftime_cgo_is_ringbuf(int fd);

// Check if fd is a map
// Returns 1 if true, 0 if false
int bpftime_cgo_is_map_fd(int fd);

// === Program Functions ===

// Load a BPF program
// Returns fd on success, negative on error
int bpftime_cgo_prog_load(const char* name, const bpftime_cgo_ebpf_inst* insns,
                          size_t insn_cnt, int prog_type);

// Check if fd is a program
// Returns 1 if true, 0 if false
int bpftime_cgo_is_prog_fd(int fd);

// === Attach Functions ===

// Create a uprobe perf event
// Returns perf event fd on success, negative on error
int bpftime_cgo_uprobe_create(int pid, const char* path, uint64_t offset,
                              int retprobe, size_t ref_ctr_off);

// Create a kprobe perf event
// Returns perf event fd on success, negative on error
int bpftime_cgo_kprobe_create(const char* func_name, uint64_t addr,
                              int retprobe, size_t ref_ctr_off);

// Create a tracepoint perf event
// Returns perf event fd on success, negative on error
int bpftime_cgo_tracepoint_create(int pid, int32_t tp_id);

// Attach a perf event to a BPF program
// Returns 0 on success, negative on error
int bpftime_cgo_attach_perf_to_bpf(int perf_fd, int bpf_fd);

// Attach a perf event to a BPF program with cookie
// Returns 0 on success, negative on error
int bpftime_cgo_attach_perf_to_bpf_with_cookie(int perf_fd, int bpf_fd, uint64_t cookie);

// Enable a perf event
// Returns 0 on success, negative on error
int bpftime_cgo_perf_enable(int fd);

// Disable a perf event
// Returns 0 on success, negative on error
int bpftime_cgo_perf_disable(int fd);

// Check if fd is a perf event
// Returns 1 if true, 0 if false
int bpftime_cgo_is_perf_event_fd(int fd);

// === Ring Buffer Functions ===

// Poll the ring buffer for data
// Calls cb for each record, passes ctx to callback
// Returns number of records processed, negative on error
int bpftime_cgo_ringbuf_poll(int fd, void* ctx, bpftime_cgo_ringbuf_cb cb);

// === Utility Functions ===

// Close a bpftime fd (map, prog, or perf event)
void bpftime_cgo_close(int fd);

// Get the last error code
int bpftime_cgo_get_error(void);

#ifdef __cplusplus
}
#endif

#endif // BPFTIME_CGO_H
