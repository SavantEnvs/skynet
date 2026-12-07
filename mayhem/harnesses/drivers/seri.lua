-- skynet.core unpack (lua-seri.c): the serialized Lua values carried by every inter-service and
-- cluster/harbor message, decoded with skynet.unpack / skynet.unpackn.
local data = ...
local seri = require "seri"
local h = require "fuzzhelper"
local p, n = h.buf(data)
pcall(seri.unpack, p, n)
pcall(seri.unpackn, p, n, 0)
if n > 0 then pcall(seri.unpackn, p, n, data:byte(1) % (n + 1), 2) end
h.free(p)
