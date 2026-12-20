#include "event_bus.h"
#include "crypto.h"

#include <algorithm>
#include <exception>

namespace jarvis::core {
namespace {

constexpr std::uint8_t kCriticalPriority = 2;

std::string event_context(const Event& event, const char* action) {
    return Logger::make_context({
        {"action", action},
        {"event_id", event.id},
        {"event_type", event.type},
        {"source", event.source},
        {"priority", std::to_string(static_cast<int>(event.priority))},
        {"correlation_id", event.correlation_id},
        {"trace_id", event.trace_id},
    });
}

} // namespace

EventBus::EventBus(Logger* logger)
    : EventBus(logger, Options{}) {}

EventBus::EventBus(Logger* logger, Options options)
    : logger_(logger != nullptr ? logger : &Logger::instance()),
      options_(std::move(options)),
      queue_(options_.max_queue_size),
      audit_(options_.audit) {}

EventBus::~EventBus() {
    stop();
}

std::string EventBus::generate_event_id() {
    return Crypto::generate_random_uuid();
}

Event EventBus::make_event(std::string type, std::string source, std::uint8_t priority,
                           std::any payload, std::string correlation_id, std::string trace_id) {
    Event event;
    event.id = generate_event_id();
    event.type = std::move(type);
    event.source = std::move(source);
    event.priority = priority > kCriticalPriority ? kCriticalPriority : priority;
    event.payload = std::move(payload);
    event.correlation_id = std::move(correlation_id);
    event.trace_id = std::move(trace_id);
    return event;
}

SubscriptionId EventBus::subscribe(const std::string& topic, EventHandler handler,
                                   int priority, bool is_async) {
    if (!handler) {
        throw std::invalid_argument("event handler must not be empty");
    }
    auto subscription = std::make_shared<Subscription>();
    subscription->id = next_subscription_id_++;
    subscription->topic = topic.empty() ? "*" : topic;
    subscription->handler = std::move(handler);
    subscription->priority = priority;
    subscription->is_async = is_async;
    subscription->order = next_order_++;

    {
        std::unique_lock<std::shared_mutex> lock(subscriptions_mutex_);
        subscriptions_[subscription->topic].push_back(subscription);
    }
    if (logger_ != nullptr && logger_->should_log(LogLevel::Debug)) {
        logger_->debug("subscribed to topic '" + subscription->topic + "'",
                       Logger::make_context({{"subscription_id", std::to_string(subscription->id)},
                                             {"priority", std::to_string(priority)},
                                             {"async", is_async ? "true" : "false"}}));
    }
    return subscription->id;
}

bool EventBus::unsubscribe(SubscriptionId subscription_id) {
    std::unique_lock<std::shared_mutex> lock(subscriptions_mutex_);
    for (auto it = subscriptions_.begin(); it != subscriptions_.end(); ++it) {
        auto& list = it->second;
        const auto found = std::find_if(list.begin(), list.end(),
                                        [subscription_id](const SubPtr& sub) {
                                            return sub->id == subscription_id;
                                        });
        if (found != list.end()) {
            list.erase(found);
            if (list.empty()) {
                subscriptions_.erase(it);
            }
            return true;
        }
    }
    return false;
}

std::size_t EventBus::unsubscribe_topic(const std::string& topic) {
    std::unique_lock<std::shared_mutex> lock(subscriptions_mutex_);
    const auto it = subscriptions_.find(topic);
    if (it == subscriptions_.end()) {
        return 0;
    }
    const std::size_t removed = it->second.size();
    subscriptions_.erase(it);
    return removed;
}

std::size_t EventBus::subscriber_count(const std::string& topic) const {
    std::shared_lock<std::shared_mutex> lock(subscriptions_mutex_);
    if (topic == "*") {
        std::size_t total = 0;
        for (const auto& [pattern, list] : subscriptions_) {
            (void)pattern;
            total += list.size();
        }
        return total;
    }
    std::size_t total = 0;
    for (const auto& [pattern, list] : subscriptions_) {
        if (topic_matches(pattern, topic)) {
            total += list.size();
        }
    }
    return total;
}

bool EventBus::topic_matches(const std::string& pattern, const std::string& topic) {
    if (pattern == "*" || pattern == "#") {
        return true;
    }
    if (pattern == topic) {
        return true;
    }
    if (pattern.size() > 2 && pattern.compare(pattern.size() - 2, 2, ".*") == 0) {
        const std::string_view prefix(pattern.data(), pattern.size() - 1);
        return topic.size() >= prefix.size() && topic.compare(0, prefix.size(), prefix) == 0;
    }
    return false;
}

bool EventBus::is_duplicate(const std::string& id) {
    if (!options_.deduplicate || id.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(dedup_mutex_);
    if (seen_ids_.count(id) != 0) {
        return true;
    }
    seen_ids_.insert(id);
    seen_order_.push_back(id);
    const std::size_t window = options_.dedup_window == 0 ? seen_order_.size() : options_.dedup_window;
    while (seen_order_.size() > window) {
        seen_ids_.erase(seen_order_.front());
        seen_order_.pop_front();
    }
    return false;
}

std::vector<EventBus::SubPtr> EventBus::resolve_subscribers(const std::string& topic) const {
    std::vector<SubPtr> result;
    {
        std::shared_lock<std::shared_mutex> lock(subscriptions_mutex_);
        for (const auto& [pattern, list] : subscriptions_) {
            if (topic_matches(pattern, topic)) {
                result.insert(result.end(), list.begin(), list.end());
            }
        }
    }
    std::sort(result.begin(), result.end(), [](const SubPtr& lhs, const SubPtr& rhs) {
        if (lhs->priority != rhs->priority) {
            return lhs->priority > rhs->priority;
        }
        return lhs->order < rhs->order;
    });
    return result;
}

void EventBus::invoke(const SubPtr& subscription, const Event& event) {
    try {
        subscription->handler(event);
    } catch (const std::exception& e) {
        if (logger_ != nullptr) {
            logger_->error("event handler failed: " + std::string(e.what()),
                           Logger::make_context({{"subscription_id", std::to_string(subscription->id)},
                                                 {"topic", subscription->topic},
                                                 {"event_id", event.id},
                                                 {"event_type", event.type}}));
        }
    } catch (...) {
        if (logger_ != nullptr) {
            logger_->error("event handler failed with unknown exception",
                           Logger::make_context({{"subscription_id", std::to_string(subscription->id)},
                                                 {"topic", subscription->topic},
                                                 {"event_id", event.id}}));
        }
    }
}

void EventBus::post_async_handler(const SubPtr& subscription, const Event& event) {
    if (handler_pool_running_.load(std::memory_order_acquire)) {
        if (!handler_tasks_.push(std::make_pair(subscription, event))) {
            invoke(subscription, event);
        }
        return;
    }
    if (!async_fallback_warned_.exchange(true)) {
        if (logger_ != nullptr) {
            logger_->warn("EventBus is not started: async handlers run inline");
        }
    }
    invoke(subscription, event);
}

void EventBus::audit_event(const Event& event, const char* action) {
    if (!audit_.load(std::memory_order_relaxed) || logger_ == nullptr) {
        return;
    }
    logger_->audit(action, event.source, event_context(event, action));
}

std::size_t EventBus::publish(const Event& event) {
    if (is_duplicate(event.id)) {
        if (logger_ != nullptr) {
            logger_->debug("duplicate event ignored",
                           Logger::make_context({{"event_id", event.id},
                                                 {"event_type", event.type}}));
        }
        return 0;
    }
    audit_event(event, "event.published");
    const auto subscribers = resolve_subscribers(event.type);
    for (const auto& subscription : subscribers) {
        if (subscription->is_async) {
            post_async_handler(subscription, event);
        } else {
            invoke(subscription, event);
        }
    }
    return subscribers.size();
}

bool EventBus::publish_async(Event event) {
    if (is_duplicate(event.id)) {
        if (logger_ != nullptr) {
            logger_->debug("duplicate event ignored",
                           Logger::make_context({{"event_id", event.id},
                                                 {"event_type", event.type}}));
        }
        return false;
    }
    audit_event(event, "event.queued");
    const int priority = static_cast<int>(event.priority);
    if (!queue_.push(std::move(event), priority)) {
        if (logger_ != nullptr) {
            logger_->warn("event was not queued because the event bus is stopped");
        }
        return false;
    }
    return true;
}

void EventBus::dispatch(const Event& event) {
    const auto subscribers = resolve_subscribers(event.type);
    for (const auto& subscription : subscribers) {
        if (subscription->is_async) {
            post_async_handler(subscription, event);
        } else {
            invoke(subscription, event);
        }
    }
}

void EventBus::worker_loop() {
    for (;;) {
        try {
            while (running_.load(std::memory_order_acquire)) {
                Event event;
                if (!queue_.pop(event, std::chrono::milliseconds(100))) {
                    continue;
                }
                dispatch(event);
            }
            return;
        } catch (const std::exception& e) {
            if (logger_ != nullptr) {
                logger_->error("event worker recovered from exception: " + std::string(e.what()));
            }
            if (!running_.load(std::memory_order_acquire)) {
                return;
            }
        } catch (...) {
            if (logger_ != nullptr) {
                logger_->error("event worker recovered from unknown exception");
            }
            if (!running_.load(std::memory_order_acquire)) {
                return;
            }
        }
    }
}

void EventBus::async_handler_loop() {
    for (;;) {
        std::pair<SubPtr, Event> task;
        if (!handler_tasks_.pop(task, std::chrono::milliseconds(100))) {
            if (!handler_pool_running_.load(std::memory_order_acquire)) {
                return;
            }
            continue;
        }
        invoke(task.first, task.second);
    }
}

void EventBus::start(std::size_t worker_threads) {
    std::lock_guard<std::mutex> lifecycle(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return;
    }
    if (worker_threads == 0) {
        worker_threads = options_.worker_threads;
    }
    if (worker_threads == 0) {
        worker_threads = 1;
    }
    queue_.reopen();
    running_.store(true, std::memory_order_release);
    workers_.reserve(worker_threads);
    for (std::size_t i = 0; i < worker_threads; ++i) {
        try {
            workers_.emplace_back(&EventBus::worker_loop, this);
        } catch (const std::exception& e) {
            if (logger_ != nullptr) {
                logger_->error("failed to create event worker: " + std::string(e.what()));
            }
            break;
        }
    }
    if (workers_.empty()) {
        running_.store(false, std::memory_order_release);
        throw std::runtime_error("EventBus::start: unable to create worker threads");
    }

    std::lock_guard<std::mutex> handler_lock(handler_lifecycle_mutex_);
    if (!handler_pool_running_.load(std::memory_order_acquire)) {
        handler_tasks_.reopen();
        handler_pool_running_.store(true, std::memory_order_release);
        const std::size_t threads =
            options_.async_handler_threads == 0 ? 1 : options_.async_handler_threads;
        handler_workers_.reserve(threads);
        for (std::size_t i = 0; i < threads; ++i) {
            try {
                handler_workers_.emplace_back(&EventBus::async_handler_loop, this);
            } catch (const std::exception& e) {
                if (logger_ != nullptr) {
                    logger_->error("failed to create async handler worker: " + std::string(e.what()));
                }
                break;
            }
        }
        if (handler_workers_.empty()) {
            handler_pool_running_.store(false, std::memory_order_release);
        }
    }
    if (logger_ != nullptr) {
        logger_->info("event bus started",
                      Logger::make_context({{"workers", std::to_string(workers_.size())},
                                            {"async_handler_threads",
                                             std::to_string(handler_workers_.size())}}));
    }
}

void EventBus::stop() {
    std::lock_guard<std::mutex> lifecycle(lifecycle_mutex_);
    running_.store(false, std::memory_order_release);
    queue_.close();
    for (auto& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    workers_.clear();
    queue_.clear();

    {
        std::lock_guard<std::mutex> handler_lock(handler_lifecycle_mutex_);
        handler_pool_running_.store(false, std::memory_order_release);
        handler_tasks_.close();
        for (auto& worker : handler_workers_) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        handler_workers_.clear();
        handler_tasks_.clear();
    }
}

bool EventBus::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

std::size_t EventBus::pending() const {
    return queue_.size();
}

void EventBus::set_audit_enabled(bool enabled) {
    audit_.store(enabled, std::memory_order_relaxed);
}

bool EventBus::audit_enabled() const {
    return audit_.load(std::memory_order_relaxed);
}

} // namespace jarvis::core
