-- SPDX-License-Identifier: Apache-2.0
-- Single-RTT atomic revocation (O(1) root_epoch + chain_ids) + shared root_epoch quota check/INCR.
-- KEYS[1] = vest:revoked:epoch:{root_epoch}
-- KEYS[2] = vest:quota:epoch:{root_epoch}
-- KEYS[3..N] = vest:revoked:jti:{jti_i} for each jti in chain_ids
-- ARGV[1] = max_calls (integer)
-- ARGV[2] = quota_ttl_sec (integer)

if redis.call('EXISTS', KEYS[1]) == 1 then
  return {0, 'REVOKED_ROOT_EPOCH', 0}
end

for i = 3, #KEYS do
  if redis.call('EXISTS', KEYS[i]) == 1 then
    return {0, 'REVOKED_BRANCH_JTI', 0}
  end
end

local max_calls = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
local current = tonumber(redis.call('GET', KEYS[2]) or '0')

if current >= max_calls then
  return {0, 'QUOTA_EXCEEDED', current}
end

local next_val = redis.call('INCR', KEYS[2])
if next_val == 1 then
  redis.call('EXPIRE', KEYS[2], ttl)
end

return {1, 'OK', next_val}
