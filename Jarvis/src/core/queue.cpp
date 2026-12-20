#include "queue.h"

#include <functional>
#include <string>

namespace jarvis::core {

template class Queue<std::string>;
template class Queue<std::vector<std::uint8_t>>;
template class Queue<std::function<void()>>;

template class PriorityQueue<std::string>;
template class PriorityQueue<std::pair<int, std::string>>;

template class DelayedQueue<std::string>;

} // namespace jarvis::core
