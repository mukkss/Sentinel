#pragma once

#include <cstdint>
#include <string>

// Same schema as the BPF C code
struct event_t {
    uint64_t timestamp_ns;
    uint32_t pid;
    uint32_t bytes;
    char comm[16];
    uint8_t event_type; // 0=READ, 1=WRITE, 2=SEND
} __attribute__((packed));


class EventTransport {
public:
    virtual ~EventTransport() = default;

    // Initializes the transport layer (e.g. opens socket / allocates SHM)
    virtual bool initialize() = 0;

    // Publishes a structured binary event to the downstream pipeline
    virtual bool publish(const event_t& event) = 0;

    // Gracefully closes the transport
    virtual void close() = 0;
};
