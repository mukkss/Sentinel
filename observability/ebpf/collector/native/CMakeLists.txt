cmake_minimum_required(VERSION 3.10)
project(sentinel-ebpf-loader C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Configure Debug/Release profiles
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
endif()

# Find libbpf and libelf dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf)

# Directories
set(KERNEL_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/kernel)
set(USERSPACE_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/userspace)
set(BUILD_DIR ${CMAKE_CURRENT_BINARY_DIR})

# Tools
set(CLANG_CMD "clang")
set(BPFTOOL_CMD "bpftool")

# eBPF Kernel program
set(BPF_C_FILE ${KERNEL_SRC_DIR}/syscall_tracker.bpf.c)
set(BPF_O_FILE ${BUILD_DIR}/syscall_tracker.bpf.o)
set(SKEL_H_FILE ${BUILD_DIR}/syscall_tracker.skel.h)
set(VMLINUX_H_FILE ${BUILD_DIR}/vmlinux.h)

# 0. Generate vmlinux.h from the running kernel
add_custom_command(
    OUTPUT ${VMLINUX_H_FILE}
    COMMAND ${BPFTOOL_CMD} btf dump file /sys/kernel/btf/vmlinux format c > ${VMLINUX_H_FILE}
    COMMENT "Dumping vmlinux.h from the host kernel via bpftool"
    VERBATIM
)

# 1. Compile BPF C to BPF object (bytecode) using clang
add_custom_command(
    OUTPUT ${BPF_O_FILE}
    COMMAND ${CLANG_CMD} -g -O2 -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I${BUILD_DIR} -c ${BPF_C_FILE} -o ${BPF_O_FILE}
    DEPENDS ${BPF_C_FILE} ${VMLINUX_H_FILE}
    COMMENT "Compiling BPF C program to BPF object file"
    VERBATIM
)

# 2. Generate BPF Skeleton using bpftool
add_custom_command(
    OUTPUT ${SKEL_H_FILE}
    COMMAND ${BPFTOOL_CMD} gen skeleton ${BPF_O_FILE} > ${SKEL_H_FILE}
    DEPENDS ${BPF_O_FILE}
    COMMENT "Generating BPF skeleton header from object file"
    VERBATIM
)

# Dummy target to ensure skeleton and vmlinux.h are built before the C++ executable
add_custom_target(bpf_skeleton DEPENDS ${SKEL_H_FILE} ${VMLINUX_H_FILE})

# 3. Build Userspace C++ Loader
include_directories(
    ${USERSPACE_SRC_DIR}
    ${BUILD_DIR}
    ${LIBBPF_INCLUDE_DIRS}
)

add_executable(sentinel-ebpf-loader
    ${USERSPACE_SRC_DIR}/loader.cpp
    ${USERSPACE_SRC_DIR}/UnixSocketTransport.cpp
)

target_link_libraries(sentinel-ebpf-loader
    ${LIBBPF_LIBRARIES}
    elf
    z
)

add_dependencies(sentinel-ebpf-loader bpf_skeleton)
