#pragma once

#include "EventTransport.h"
#include <string>

class UnixSocketTransport : public EventTransport {
public:
    explicit UnixSocketTransport(std::string socket_path);
    ~UnixSocketTransport() override;

    bool initialize() override;
    bool publish(const event_t& event) override;
    void close() override;

private:
    std::string socket_path_;
    int fd_;
};
