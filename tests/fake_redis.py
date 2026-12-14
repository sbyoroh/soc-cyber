"""In-memory Redis stand-in for isolated SentinelX unit tests."""
import fnmatch
import threading
import time


class FakeRedis:
    def __init__(self):
        self.lock = threading.RLock()
        self.offset = 0.0
        self.reset()

    def reset(self):
        with self.lock:
            self.offset = 0.0
            self.data = {}
            self.expiry = {}
            self.zsets = {}

    def _now(self):
        return time.time() + self.offset

    def _purge(self, key):
        if key in self.data and key in self.expiry:
            if self.expiry[key] <= self._now():
                self.data.pop(key, None)
                self.expiry.pop(key, None)
        if key not in self.data:
            self.expiry.pop(key, None)

    def get(self, key):
        with self.lock:
            self._purge(key)
            return self.data.get(key)

    def set(self, key, value, ex=None, nx=False, px=None):
        with self.lock:
            self._purge(key)
            if nx and key in self.data:
                return False
            self.data[key] = str(value)
            if ex is not None:
                self.expiry[key] = self._now() + float(ex)
            elif px is not None:
                self.expiry[key] = self._now() + float(px) / 1000
            else:
                self.expiry.pop(key, None)
            return True

    def exists(self, *keys):
        with self.lock:
            count = 0
            for key in keys:
                self._purge(key)
                if key in self.data:
                    count += 1
            return count

    def delete(self, *keys):
        with self.lock:
            removed = 0
            for key in keys:
                self._purge(key)
                found = False
                if key in self.data:
                    self.data.pop(key, None)
                    found = True
                if key in self.zsets:
                    self.zsets.pop(key, None)
                    found = True
                if found:
                    removed += 1
                self.expiry.pop(key, None)
            return removed

    def incr(self, key, amount=1):
        with self.lock:
            self._purge(key)
            current = int(self.data.get(key, "0"))
            value = current + int(amount)
            self.data[key] = str(value)
            return value

    def expire(self, key, seconds):
        with self.lock:
            self._purge(key)
            if key not in self.data and key not in self.zsets:
                return False
            self.expiry[key] = self._now() + float(seconds)
            return True

    def ttl(self, key):
        with self.lock:
            self._purge(key)
            if key not in self.data and key not in self.zsets:
                return -2
            if key not in self.expiry:
                return -1
            return max(0, int(self.expiry[key] - self._now()))

    def time(self):
        now = self._now()
        seconds = int(now)
        micros = int(round((now - seconds) * 1_000_000))
        if micros >= 1_000_000:
            seconds += 1
            micros -= 1_000_000
        return seconds, micros

    def scan_iter(self, match=None, count=None):
        with self.lock:
            keys = []
            for key in list(self.data) + list(self.zsets):
                self._purge(key)
                if key in self.data or key in self.zsets:
                    if match is None or fnmatch.fnmatchcase(key, match):
                        keys.append(key)
        for key in sorted(set(keys)):
            yield key

    def ping(self):
        return True

    def close(self):
        return None

    def _zprune(self, key, limit=None, inclusive=False):
        zset = self.zsets.get(key, {})
        if limit is None:
            return zset
        for member in list(zset):
            score = zset[member]
            if score <= limit if inclusive else score < limit:
                zset.pop(member, None)
        return zset

    def eval(self, script, numkeys, *args):
        with self.lock:
            keys = list(args[:numkeys])
            values = list(args[numkeys:])
            now = self._now()
            if "ZCARD" in script and "ZADD" not in script:
                self._zprune(keys[2], now, inclusive=True)
                detected = int(self.get(keys[0]) or 0)
                blocked = int(self.get(keys[1]) or 0)
                active = len(self.zsets.get(keys[2], {}))
                return [detected, blocked, active]
            if "return {changed, count" in script:
                previous = self.get(keys[0])
                zset = self.zsets.setdefault(keys[1], {})
                for member in list(zset):
                    if zset[member] < now - 60:
                        zset.pop(member, None)
                zset[values[1]] = now
                count = len(zset)
                self.expiry[keys[1]] = now + 120
                self.set(keys[0], values[0], ex=86400)
                changed = 1 if previous and previous != values[0] else 0
                return [
                    changed,
                    count,
                    int(now),
                    int(round((now - int(now)) * 1_000_000)),
                ]
            if "ZREMRANGEBYSCORE" in script and "INCR" in script:
                self._zprune(keys[3], now, inclusive=True)
                if self.exists(keys[2]):
                    return 0
                ttl = int(values[0])
                self.set(keys[2], "blocked", ex=ttl)
                self.incr(keys[0])
                self.incr(keys[1])
                if values[1]:
                    self.zsets.setdefault(keys[3], {})[values[1]] = now + ttl
                return 1
            raise NotImplementedError("Unsupported Lua script in test fake.")

    def pipeline(self):
        return FakePipeline(self)


class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self.buffer = []
        self.immediate = False
        self.watching = set()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.reset()

    def reset(self):
        self.buffer = []
        self.immediate = False
        self.watching.clear()

    def watch(self, *keys):
        self.watching.update(keys)
        self.immediate = True
        self.buffer = []
        return True

    def multi(self):
        self.immediate = False
        self.buffer = []
        return self

    def execute(self):
        if self.immediate or not self.buffer:
            return []
        ops = self.buffer
        self.buffer = []
        results = []
        for name, args, kwargs in ops:
            results.append(getattr(self.redis, name)(*args, **kwargs))
        return results

    def _call(self, name, *args, **kwargs):
        if self.immediate:
            return getattr(self.redis, name)(*args, **kwargs)
        self.buffer.append((name, args, kwargs))
        return self

    def get(self, *args, **kwargs):
        return self._call("get", *args, **kwargs)

    def exists(self, *args, **kwargs):
        return self._call("exists", *args, **kwargs)

    def set(self, *args, **kwargs):
        return self._call("set", *args, **kwargs)

    def delete(self, *args, **kwargs):
        return self._call("delete", *args, **kwargs)

    def incr(self, *args, **kwargs):
        return self._call("incr", *args, **kwargs)

    def expire(self, *args, **kwargs):
        return self._call("expire", *args, **kwargs)

    def ttl(self, *args, **kwargs):
        return self._call("ttl", *args, **kwargs)
