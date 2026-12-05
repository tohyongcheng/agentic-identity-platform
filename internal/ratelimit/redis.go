package ratelimit

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisLimiter is a shared token-bucket limiter over Redis. The
// bucket lives in one hash per key (tokens, last refill in ms,
// per_minute, burst) and the whole refill-check-consume step is a
// single Lua script, which Redis executes atomically — two replicas
// racing on the last token cannot both succeed.
//
// Keys expire after 1h idle (a bucket idle that long would be full
// on refill anyway). Optional backend: use it when the deployment
// already runs Redis; otherwise the Postgres limiter needs no
// extra service.
type RedisLimiter struct {
	client *redis.Client
	now    func() time.Time // nil = time.Now; injectable for tests
}

// NewRedisLimiter dials addr (e.g. "localhost:6379"). The caller
// owns the client lifecycle; Close it on shutdown.
func NewRedisLimiter(addr string) *RedisLimiter {
	return &RedisLimiter{client: redis.NewClient(&redis.Options{Addr: addr})}
}

// NewRedisLimiterWithClient is NewRedisLimiter for a caller-owned client.
func NewRedisLimiterWithClient(c *redis.Client) *RedisLimiter {
	return &RedisLimiter{client: c}
}

// Close closes the Redis client.
func (l *RedisLimiter) Close() error { return l.client.Close() }

func (l *RedisLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

const redisAllowLua = `
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens'))
local last = tonumber(redis.call('HGET', KEYS[1], 'last'))
local now = tonumber(ARGV[1])
local per_minute = tonumber(ARGV[2])
local burst = tonumber(ARGV[3])
if tokens == nil then tokens = burst end
if last == nil then last = now end
local refilled = math.min(burst, tokens + (now - last) / 1000 * per_minute / 60)
if refilled < 0 then refilled = 0 end
if refilled >= 1 then
  redis.call('HMSET', KEYS[1], 'tokens', refilled - 1, 'last', now, 'per_minute', per_minute, 'burst', burst)
  redis.call('PEXPIRE', KEYS[1], 3600000)
  return {1, refilled - 1}
else
  redis.call('HMSET', KEYS[1], 'tokens', refilled, 'last', now, 'per_minute', per_minute, 'burst', burst)
  redis.call('PEXPIRE', KEYS[1], 3600000)
  return {0, refilled}
end`

// toFloat converts a go-redis reply value (int64, float64 or
// string) to float64.
func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	case []byte:
		f, err := strconv.ParseFloat(string(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// Allow atomically consumes one token for key under lim.
func (l *RedisLimiter) Allow(key string, lim Limit) (bool, time.Duration) {
	if lim.PerMinute <= 0 {
		return true, 0
	}
	burst := lim.Burst
	if burst <= 0 {
		burst = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := l.client.Eval(ctx, redisAllowLua, []string{"aip:rl:" + key},
		l.clock().UnixMilli(), lim.PerMinute, burst).Result()
	if err != nil {
		return false, 0
	}
	vals, ok := res.([]interface{})
	if !ok || len(vals) != 2 {
		return false, 0
	}
	allowed, ok := toFloat(vals[0])
	if !ok {
		return false, 0
	}
	remaining, ok := toFloat(vals[1])
	if !ok {
		return false, 0
	}
	if allowed >= 1 {
		return true, 0
	}
	deficit := 1 - remaining
	if deficit < 0 {
		deficit = 0
	}
	wait := time.Duration(deficit * 60.0 / float64(lim.PerMinute) * float64(time.Second))
	return false, wait
}

// Remaining reports the refilled token count without consuming
// one. Advisory: a concurrent replica may consume between the read
// and the caller's Allow.
func (l *RedisLimiter) Remaining(key string, lim Limit) float64 {
	if lim.PerMinute <= 0 {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	vals, err := l.client.HMGet(ctx, "aip:rl:"+key, "tokens", "last", "per_minute", "burst").Result()
	if err != nil {
		return -1
	}
	if len(vals) < 4 || vals[0] == nil {
		if lim.Burst > 0 {
			return float64(lim.Burst)
		}
		return 1
	}
	tokens, ok := toFloat(vals[0])
	if !ok {
		return -1
	}
	lastMs, ok := toFloat(vals[1])
	if !ok {
		return -1
	}
	perMin, ok := toFloat(vals[2])
	if !ok || perMin <= 0 {
		perMin = float64(lim.PerMinute)
	}
	burst, ok := toFloat(vals[3])
	if !ok || burst <= 0 {
		burst = float64(lim.Burst)
	}
	now := l.clock()
	refilled := tokens + float64(now.UnixMilli()-int64(lastMs))/1000*perMin/60.0
	if refilled > burst {
		refilled = burst
	}
	if refilled < 0 {
		refilled = 0
	}
	return refilled
}

var _ Limiter = (*RedisLimiter)(nil)
