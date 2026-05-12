from collections import deque

QUEUE = deque()

def push_log(data: dict):
    QUEUE.append(data)


def pop_log():
    if QUEUE:
        return QUEUE.popleft()
    return None


def queue_size():
    return len(QUEUE)