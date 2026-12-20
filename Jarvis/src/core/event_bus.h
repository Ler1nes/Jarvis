#pragma once

#include "logger.h"
#include "queue.h"

#include <any>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace jarvis::core {

using SubscriptionId = std::uint64_t;

struct Event {
    std::string id;
    std::string type;
    std::chrono::system_clock::time_point timestamp = std::chrono::system_clock::now();
    std::string source;
    std::uint8_t priority = 0;
    std::any payload;
    std::string correlation_id;
    std::string trace_id;
};

using EventHandler = std::function<void(const Event&)>;

class EventBus {
public:
    struct Options {
        std::size_t max_queue_size = 100000;
        std::size_t dedup_window = 100000;
        bool deduplicate = true;
        bool audit = false;
        std::size_t worker_threads = 2;
        std::size_t async_handler_threads = 2;
    };

    explicit EventBus(Logger* logger = nullptr);
    EventBus(Logger* logger, Options options);
    ~EventBus();
    EventBus(const EventBus&) = delete;
    EventBus& operator=(const EventBus&) = delete;

    SubscriptionId subscribe(const std::string& topic, EventHandler handler,
                             int priority = 0, bool is_async = false);
    bool unsubscribe(SubscriptionId subscription_id);
    std::size_t unsubscribe_topic(const std::string& topic);

    std::size_t publish(const Event& event);
    bool publish_async(Event event);

    void start(std::size_t worker_threads = 0);
    void stop();
    bool running() const noexcept;
    std::size_t pending() const;
    std::size_t subscriber_count(const std::string& topic = "*") const;

    void set_audit_enabled(bool enabled);
    bool audit_enabled() const;

    static Event make_event(std::string type, std::string source, std::uint8_t priority = 0,
                            std::any payload = {}, std::string correlation_id = {},
                            std::string trace_id = {});
    static std::string generate_event_id();

private:
    struct Subscription {
        SubscriptionId id = 0;
        std::string topic;
        EventHandler handler;
        int priority = 0;
        bool is_async = false;
        std::uint64_t order = 0;
    };
    using SubPtr = std::shared_ptr<Subscription>;

    bool is_duplicate(const std::string& id);
    std::vector<SubPtr> resolve_subscribers(const std::string& topic) const;
    static bool topic_matches(const std::string& pattern, const std::string& topic);
    void invoke(const SubPtr& subscription, const Event& event);
    void dispatch(const Event& event);
    void post_async_handler(const SubPtr& subscription, const Event& event);
    void worker_loop();
    void async_handler_loop();
    void audit_event(const Event& event, const char* action);

    Logger* logger_;
    Options options_;

    mutable std::shared_mutex subscriptions_mutex_;
    std::unordered_map<std::string, std::vector<SubPtr>> subscriptions_;
    SubscriptionId next_subscription_id_ = 1;
    std::uint64_t next_order_ = 1;

    std::mutex dedup_mutex_;
    std::unordered_set<std::string> seen_ids_;
    std::deque<std::string> seen_order_;

    PriorityQueue<Event> queue_;
    std::atomic<bool> running_{false};
    std::mutex lifecycle_mutex_;
    std::vector<std::thread> workers_;

    Queue<std::pair<SubPtr, Event>> handler_tasks_;
    std::atomic<bool> handler_pool_running_{false};
    std::mutex handler_lifecycle_mutex_;
    std::vector<std::thread> handler_workers_;

    std::atomic<bool> audit_{false};
    std::atomic<bool> async_fallback_warned_{false};
};

} // namespace jarvis::core
