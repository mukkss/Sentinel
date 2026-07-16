#include "UnixSocketTransport.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <iostream>
#include <cstring>

UnixSocketTransport::UnixSocketTransport(std::string socket_path)
    : socket_path_(std::move(socket_path)), fd_(-1) {}

UnixSocketTransport::~UnixSocketTransport() {
    close();
}

bool UnixSocketTransport::initialize() {
    fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd_ < 0) {
        std::cerr << "Failed to create socket." << std::endl;
        return false;
    }

    struct sockaddr_un addr{};
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

    if (connect(fd_, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "Failed to connect to socket: " << socket_path_ << std::endl;
        ::close(fd_);
        fd_ = -1;
        return false;
    }

    return true;
}

bool UnixSocketTransport::publish(const event_t& event) {
    if (fd_ < 0) return false;

    // Send binary packed struct over the wire
    ssize_t bytes_sent = send(fd_, &event, sizeof(event_t), 0);
    return bytes_sent == sizeof(event_t);
}

void UnixSocketTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}
