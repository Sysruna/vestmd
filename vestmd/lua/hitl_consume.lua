-- SPDX-License-Identifier: Apache-2.0
-- Atomic single-use HITL approval consumption (blocks HTTP/2 Single-Packet Replay races).
-- KEYS[1] = vest:hitl:used:{approval_jti}
-- ARGV[1] = ttl_sec

local ok = redis.call('SET', KEYS[1], '1', 'NX', 'EX', tonumber(ARGV[1]))
if ok then
  return {1, 'CONSUMED'}
else
  return {0, 'HITL_REPLAY_DETECTED'}
end
