-- skynet.netpack: the gate's 2-byte big-endian length framing over a stream of socket messages.
-- Input = records { op:u8, len:u8, payload[len] }; op&3 = fd, (op>>2)%4 picks DATA (x2) / CLOSE /
-- ERROR. Each record becomes a skynet_socket_message fed to netpack.filter, then complete packets
-- are drained with netpack.pop, as gateserver.lua does.
local data = ...
local netpack = require "skynet.netpack"
local h = require "fuzzhelper"
local types = { h.DATA, h.DATA, h.CLOSE, h.ERROR }
local q
local pos = 1
while pos <= #data do
	local op = data:byte(pos)
	local len = data:byte(pos + 1) or 0
	local payload = data:sub(pos + 2, pos + 1 + len)
	pos = pos + 2 + len
	local fd = op & 3
	local t = types[((op >> 2) & 3) + 1]
	-- socket_server never forwards an empty DATA message (a 0-byte read is a close)
	if t == h.DATA and #payload == 0 then t = h.CLOSE end
	local msg, sz = h.sockmsg(t, fd, payload)
	local r = table.pack(netpack.filter(q, msg, sz))
	h.free(msg)
	q = r[1]
	if r[2] == "data" then
		netpack.tostring(r[4], r[5])
	elseif r[2] == "more" then
		for _, m, s in netpack.pop, q do
			netpack.tostring(m, s)
		end
	end
end
if q then netpack.clear(q) end
