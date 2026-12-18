#pragma once

#include <atomic>
#include <memory>
#include <stdexcept>

namespace fs {

class Cancelled : public std::runtime_error {
public:
    Cancelled()
        : std::runtime_error("operation cancelled") {}
};

/// Copyable cancellation handle. The shared flag may be set from any thread.
class CancellationToken {
public:
    CancellationToken()
        : flag_(std::make_shared<std::atomic_bool>(false)) {}

    void cancel() const noexcept { flag_->store(true, std::memory_order_relaxed); }
    [[nodiscard]] bool cancelled() const noexcept { return flag_->load(std::memory_order_relaxed); }
    void throwIfCancelled() const
    {
        if (cancelled())
            throw Cancelled();
    }

    static CancellationToken never() { return CancellationToken(); }

private:
    std::shared_ptr<std::atomic_bool> flag_;
};

} // namespace fs
