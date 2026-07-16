# Sentinel Architecture Changelog

This document provides a high-level historical record of the architectural refactoring, modularization, and native telemetry migration applied to the Sentinel runtime security platform.

---

## Phase A: Runtime Validation & Cleanup
**Objective:** Stabilize the legacy pipeline and implement graceful degradation for AI heuristic dependencies.

### Strategic Highlights:
- **Graceful ML Degradation:** Updated the core orchestration to intelligently handle scenarios where external MLflow models are absent or fail to load. The system now falls back to basic deterministic policy checks instead of suffering fatal application crashes.
- **Configuration Centralization:** Abstracted declarative YAML policy rules out of the deep Python logic directories into a centralized configuration space, decoupling business logic from operator configurations.

---

## Phase B: Modularization & Architecture Restructuring
**Objective:** Shift Sentinel from a monolithic repository layout to a strict layer-driven topology.

### Strategic Highlights:
- **Core Logic Isolation:** Renamed the legacy `backend/` directory to `core/` to explicitly denote that this module houses pure runtime services, inference engines, and telemetry ingestion.
- **Testing & Validation Separation:** Extracted development tools and validation scripts out of the runtime codebase into a dedicated `tests/` hierarchy, ensuring that testing utilities are not bundled into production Docker images.
- **Workspace-Driven Dependency Management:** Established a unified root workspace (using UV), allowing independent components (like the core engine and the Python SDK) to be managed independently while sharing a single lockfile and virtual environment.

---

## Phase C: Deployment Pipeline Updates
**Objective:** Align containerization and CI/CD assets with the newly modularized architecture.

### Strategic Highlights:
- **Container Synchronization:** Completely restructured the Dockerfiles and Kubernetes manifests to accurately target the new `core/` module.
- **Immutable Entrypoints:** Ensured the Python worker script can be natively executed without external wrapper bash scripts, preventing containers from exiting prematurely during `uv run` environments.
- **Local Dev Orchestration:** Updated local Docker Compose volume mounts to sync the new directory structures, restoring real-time hot-reloading for local developers.

---

## Phase D: Native libbpf Migration & Core Testing
**Objective:** Replace prototype shell-based tracing with high-performance compiled binaries, and introduce comprehensive unit testing.

### Strategic Highlights:
- **High-Performance Kernel Tracing:** Replaced the fragile, overhead-heavy `bpftrace` scripts with a strictly typed, compiled C program using `libbpf`. This hooks `sys_exit` directly in the kernel and tracks state via native LRU Hash Maps.
- **Zero-Copy Binary Transport:** Replaced Python subprocess polling with a C++ userspace daemon that reads binary Ring Buffer streams and transmits highly-packed C-structs to the Python ingestion worker over a Unix Domain Socket, completely eliminating regex string-parsing bottlenecks.
- **Mock-Driven CI/CD:** Implemented a robust Pytest unit testing suite that uses monkeypatching to mock heavy PyTorch and Scikit-Learn dependencies. This ensures instantaneous logic verification in CI/CD pipelines without requiring MLflow model downloads.
- **Documentation Overhaul:** Synchronized all technical architecture guides, diagrams, and deployment manuals to match the modernized state of the repository.
