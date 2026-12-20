#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace jarvis::core {

class QueueClosedError : public std::runtime_error {
public:
    QueueClosedError() : std::runtime_error("queue is closed") {}
};

template <typename T>
class Queue {
public:
    Queue() = default;
    explicit Queue(std::size_t max_size) : max_size_(max_size) {}
    Queue(const Queue&) = delete;
    Queue& operator=(const Queue&) = delete;

    bool push(T item) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) {
                return false;
            }
            if (max_size_ != 0 && items_.size() >= max_size_) {
                items_.pop_front();
                dropped_.fetch_add(1, std::memory_order_relaxed);
            }
            items_.push_back(std::move(item));
        }
        not_empty_.notify_one();
        return true;
    }

    bool pop(T& out) {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return closed_ || !items_.empty(); });
        if (items_.empty()) {
            return false;
        }
        out = std::move(items_.front());
        items_.pop_front();
        return true;
    }

    T pop() {
        T out{};
        if (!pop(out)) {
            throw QueueClosedError();
        }
        return out;
    }

    bool pop(T& out, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!not_empty_.wait_for(lock, timeout, [this] { return closed_ || !items_.empty(); })) {
            return false;
        }
        if (items_.empty()) {
            return false;
        }
        out = std::move(items_.front());
        items_.pop_front();
        return true;
    }

    bool try_pop(T& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (items_.empty()) {
            return false;
        }
        out = std::move(items_.front());
        items_.pop_front();
        return true;
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return items_.size();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return items_.empty();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        items_.clear();
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        not_empty_.notify_all();
    }

    void reopen() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = false;
    }

    bool is_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

    std::size_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

    std::size_t max_size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return max_size_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::deque<T> items_;
    std::size_t max_size_ = 0;
    bool closed_ = false;
    std::atomic<std::size_t> dropped_{0};
};

template <typename T>
class PriorityQueue {
public:
    using Priority = int;

    PriorityQueue() = default;
    explicit PriorityQueue(std::size_t max_size) : max_size_(max_size) {}
    PriorityQueue(const PriorityQueue&) = delete;
    PriorityQueue& operator=(const PriorityQueue&) = delete;

    bool push(T item, Priority priority = 0) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) {
                return false;
            }
            if (max_size_ != 0 && heap_.size() >= max_size_) {
                drop_lowest_locked();
            }
            heap_.push_back(Entry{std::move(item), priority, next_seq_++});
            std::push_heap(heap_.begin(), heap_.end(), Compare{});
        }
        not_empty_.notify_one();
        return true;
    }

    bool pop(T& out) {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return closed_ || !heap_.empty(); });
        return take_locked(out);
    }

    T pop() {
        T out{};
        if (!pop(out)) {
            throw QueueClosedError();
        }
        return out;
    }

    bool pop(T& out, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!not_empty_.wait_for(lock, timeout, [this] { return closed_ || !heap_.empty(); })) {
            return false;
        }
        return take_locked(out);
    }

    bool try_pop(T& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        return take_locked(out);
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return heap_.size();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return heap_.empty();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        heap_.clear();
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        not_empty_.notify_all();
    }

    void reopen() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = false;
    }

    bool is_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

    std::size_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

private:
    struct Entry {
        T item;
        Priority priority;
        std::uint64_t seq;
    };

    struct Compare {
        bool operator()(const Entry& lhs, const Entry& rhs) const {
            if (lhs.priority != rhs.priority) {
                return lhs.priority < rhs.priority;
            }
            return lhs.seq > rhs.seq;
        }
    };

    bool take_locked(T& out) {
        if (heap_.empty()) {
            return false;
        }
        std::pop_heap(heap_.begin(), heap_.end(), Compare{});
        out = std::move(heap_.back().item);
        heap_.pop_back();
        return true;
    }

    void drop_lowest_locked() {
        if (heap_.empty()) {
            return;
        }
        std::size_t victim = 0;
        for (std::size_t i = 1; i < heap_.size(); ++i) {
            if (heap_[i].priority < heap_[victim].priority ||
                (heap_[i].priority == heap_[victim].priority && heap_[i].seq > heap_[victim].seq)) {
                victim = i;
            }
        }
        heap_[victim] = std::move(heap_.back());
        heap_.pop_back();
        std::make_heap(heap_.begin(), heap_.end(), Compare{});
        dropped_.fetch_add(1, std::memory_order_relaxed);
    }

    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::vector<Entry> heap_;
    std::size_t max_size_ = 0;
    std::uint64_t next_seq_ = 0;
    bool closed_ = false;
    std::atomic<std::size_t> dropped_{0};
};

template <typename T>
class DelayedQueue {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    DelayedQueue() = default;
    DelayedQueue(const DelayedQueue&) = delete;
    DelayedQueue& operator=(const DelayedQueue&) = delete;

    bool push(T item, std::chrono::milliseconds delay) {
        return push_at(std::move(item), Clock::now() + delay);
    }

    bool push_at(T item, TimePoint available_at) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) {
                return false;
            }
            heap_.push_back(Entry{std::move(item), available_at, next_seq_++});
            std::push_heap(heap_.begin(), heap_.end(), Later{});
        }
        cv_.notify_all();
        return true;
    }

    bool pop(T& out) {
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            if (heap_.empty()) {
                if (closed_) {
                    return false;
                }
                cv_.wait(lock);
                continue;
            }
            const TimePoint ready = heap_.front().ready_at;
            if (ready <= Clock::now()) {
                take_locked(out);
                return true;
            }
            if (closed_) {
                return false;
            }
            cv_.wait_until(lock, ready);
        }
    }

    T pop() {
        T out{};
        if (!pop(out)) {
            throw QueueClosedError();
        }
        return out;
    }

    bool pop(T& out, std::chrono::milliseconds timeout) {
        const TimePoint deadline = Clock::now() + timeout;
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            if (heap_.empty()) {
                if (closed_) {
                    return false;
                }
                if (cv_.wait_until(lock, deadline) == std::cv_status::timeout && heap_.empty()) {
                    return false;
                }
                continue;
            }
            const TimePoint ready = heap_.front().ready_at;
            const TimePoint now = Clock::now();
            if (ready <= now) {
                take_locked(out);
                return true;
            }
            if (closed_ || deadline <= now) {
                return false;
            }
            cv_.wait_until(lock, ready < deadline ? ready : deadline);
        }
    }

    bool try_pop(T& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (heap_.empty() || heap_.front().ready_at > Clock::now()) {
            return false;
        }
        take_locked(out);
        return true;
    }

    std::optional<std::chrono::milliseconds> time_until_ready() const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (heap_.empty()) {
            return std::nullopt;
        }
        const auto diff = heap_.front().ready_at - Clock::now();
        if (diff <= Clock::duration::zero()) {
            return std::chrono::milliseconds(0);
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(diff);
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return heap_.size();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return heap_.empty();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        heap_.clear();
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        cv_.notify_all();
    }

    void reopen() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = false;
    }

    bool is_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    struct Entry {
        T item;
        TimePoint ready_at;
        std::uint64_t seq;
    };

    struct Later {
        bool operator()(const Entry& lhs, const Entry& rhs) const {
            if (lhs.ready_at != rhs.ready_at) {
                return lhs.ready_at > rhs.ready_at;
            }
            return lhs.seq > rhs.seq;
        }
    };

    void take_locked(T& out) {
        std::pop_heap(heap_.begin(), heap_.end(), Later{});
        out = std::move(heap_.back().item);
        heap_.pop_back();
    }

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<Entry> heap_;
    std::uint64_t next_seq_ = 0;
    bool closed_ = false;
};

} // namespace jarvis::core
