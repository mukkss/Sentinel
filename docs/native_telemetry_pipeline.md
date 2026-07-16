# Native Telemetry Compilation and ABI

This document defines the compilation pipeline, validation process, and the ABI (Application Binary Interface) guarantees of the C++ libbpf telemetry loader in Sentinel.

---

## 1. Native Build Pipeline

The Sentinel native telemetry collector replaces dynamic scripting (`bpftrace`) with a compiled, production-grade `libbpf` application. 

### Compilation Flow
The process requires Clang/LLVM and the `bpftool` utility. The `CMakeLists.txt` automates these steps:

```text
syscall_tracker.bpf.c
        ↓ (clang -target bpf)
syscall_tracker.bpf.o
        ↓ (bpftool gen skeleton)
syscall_tracker.skel.h
        ↓ (CMake / clang++)
sentinel-ebpf-loader (executable)
```

1. **Kernel Object (BPF bytecode):** `clang` cross-compiles the C code into an ELF object file containing eBPF bytecode.
2. **Skeleton Header:** `bpftool` reads the ELF file and generates a C/C++ header (`.skel.h`) that drastically simplifies loading and attaching the programs to the kernel.
3. **Userspace Loader:** The C++ daemon (`loader.cpp`) `#include`s the skeleton header and is compiled into a standalone executable.

---

## 2. EventTransport Abstraction

The userspace loader uses a strictly defined abstract interface (`EventTransport`). 
**Design rule:** The loader does *not* know how events are transported.

* The `EventTransport.h` interface exposes `initialize()`, `publish(const event_t&)`, and `close()`.
* **Current Implementation:** `UnixSocketTransport.cpp` streams the binary structures over a `/var/run/sentinel/ebpf.sock` Unix Domain Socket.
* **Future Implementations:** By subclassing `EventTransport`, Sentinel can easily stream telemetry natively into Shared Memory (SHM), Kafka, or Redis without modifying `loader.cpp`.

---

## 3. Binary Event ABI Stability

To minimize overhead, Sentinel transports kernel telemetry across the IPC boundary as packed C-structs, rather than JSON strings. 

**ABI Guarantees:**
* **Struct Packing:** The `event_t` struct is declared with `__attribute__((packed))` in C++ to prevent the compiler from inserting arbitrary padding bytes.
* **Endianness:** Sentinel relies on Host-Byte Order (Little-Endian on x86_64). Because the kernel, C++ loader, and Python worker all run on the exact same host node, endianness translation is not required.
* **Schema Definition:**
  ```cpp
  struct event_t {
      uint64_t timestamp_ns;  // 8 bytes
      uint32_t pid;           // 4 bytes
      uint32_t bytes;         // 4 bytes
      char comm[16];          // 16 bytes
      uint8_t event_type;     // 1 byte (0=READ, 1=WRITE, 2=SEND)
  } __attribute__((packed));  // Total: 33 bytes
  ```
* **Versioning:** If the schema changes (e.g., adding a `cgroup_id` field), a new `struct event_v2_t` will be defined, and the magic header byte (or transport configuration) must explicitly specify the ABI version. The `EBPFReader` in Python uses `struct.unpack("<QII16sB", data)` which strictly enforces 33-byte frames.

---

## 4. Native Diagnostics

To validate performance during high-throughput benchmarking, the C++ loader outputs periodic runtime diagnostics to `stdout`.

Every 5 seconds, the loader tracks:
* **Events/sec:** The rate at which the ring buffer emits parsed syscalls.
* **Trace Bytes/sec:** The volume of syscall payloads successfully recorded.
* **Transport Failures:** Tracks IPC disconnects or full socket buffers.

These diagnostics are handled using `std::atomic` counters without blocking the hot path.
