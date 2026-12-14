"""Redis-backed counters, blacklists, TTL reads, and atomic block operations."""
import hashlib

from fastapi import HTTPException
from redis.exceptions import RedisError

BLOCK_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000

redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', now)

if redis.call('EXISTS', KEYS[3]) == 1 then
    return 0
end

redis.call('SET', KEYS[3], 'blocked', 'EX', ARGV[1])
redis.call('INCR', KEYS[1])
redis.call('INCR', KEYS[2])

if ARGV[2] ~= '' then
    redis.call(
        'ZADD',
        KEYS[4],
        now + tonumber(ARGV[1]),
        ARGV[2]
    )
end

return 1
"""

STATS_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000

redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)

return {
    tonumber(redis.call('GET', KEYS[1]) or '0'),
    tonumber(redis.call('GET', KEYS[2]) or '0'),
    redis.call('ZCARD', KEYS[3])
}
"""


class RedisStore:
    def __init__(self, client, prefix, block_ttl, logger):
        self.client = client
        self.prefix = prefix
        self.block_ttl = block_ttl
        self.logger = logger

    def key(self, suffix):
        return f"{self.prefix}:{suffix}"

    def call(self, method, *args, **kwargs):
        try:
            return getattr(self.client, method)(*args, **kwargs)
        except RedisError:
            self.logger.exception("Redis operation failed: %s", method)
            raise HTTPException(
                status_code=503,
                detail="Redis unavailable. Check the Redis service.",
            )

    def scan(self, pattern, limit=1000):
        keys = []
        try:
            for key in self.client.scan_iter(match=self.key(pattern), count=200):
                keys.append(key)
                if len(keys) >= limit:
                    break
        except RedisError:
            self.logger.exception("Redis scan failed: %s", pattern)
            raise HTTPException(
                status_code=503,
                detail="Redis unavailable. Check the Redis service.",
            ) from None
        return keys

    def ttls(self, keys):
        if not keys:
            return []
        try:
            with self.client.pipeline() as pipe:
                for key in keys:
                    pipe.ttl(key)
                return [int(value) for value in pipe.execute()]
        except RedisError:
            self.logger.exception("Redis TTL lookup failed.")
            raise HTTPException(
                status_code=503,
                detail="Redis unavailable. Check the Redis service.",
            ) from None

    def save_block(self, blacklist_key, username=None):
        user_hash = ""
        if username:
            user_hash = hashlib.sha256(username.encode("utf-8")).hexdigest()
        created = self.call(
            "eval",
            BLOCK_SCRIPT,
            4,
            self.key("threats_detected"),
            self.key("threats_blocked"),
            blacklist_key,
            self.key("high_risk_accounts"),
            self.block_ttl,
            user_hash,
        )
        return bool(created)

    def evaluate_stats(self):
        return self.call(
            "eval",
            STATS_SCRIPT,
            3,
            self.key("threats_detected"),
            self.key("threats_blocked"),
            self.key("high_risk_accounts"),
        )
