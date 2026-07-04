// This module provides a fixed-capacity thread-safe FIFO for immutable worker events. Failed pushes
// increment an atomic overflow counter instead of allocating or blocking producers. Consumers may
// poll or wait briefly, enabling prompt and deterministic shutdown.
#ifndef AUDIOSCOPE_SRC_BOUNDED_QUEUE_H_
#define AUDIOSCOPE_SRC_BOUNDED_QUEUE_H_

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <optional>
#include <utility>

namespace audioscope {

template <typename T, std::size_t Capacity>
class BoundedQueue {
 public:
  bool TryPush(T value) {
    std::lock_guard lock(mutex_);
    if (size_ == Capacity) {
      drops_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    slots_[tail_] = std::move(value);
    tail_ = (tail_ + 1) % Capacity;
    ++size_;
    ready_.notify_one();
    return true;
  }

  bool TryPop(T& value) {
    std::lock_guard lock(mutex_);
    if (size_ == 0) {
      return false;
    }
    value = std::move(*slots_[head_]);
    slots_[head_].reset();
    head_ = (head_ + 1) % Capacity;
    --size_;
    return true;
  }

  [[nodiscard]] std::uint64_t drops() const noexcept {
    return drops_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t size() const {
    std::lock_guard lock(mutex_);
    return size_;
  }

 private:
  std::array<std::optional<T>, Capacity> slots_{};
  mutable std::mutex mutex_;
  std::condition_variable ready_;
  std::size_t head_ = 0;
  std::size_t tail_ = 0;
  std::size_t size_ = 0;
  std::atomic<std::uint64_t> drops_{0};
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_BOUNDED_QUEUE_H_
