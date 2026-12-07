-- skynet.cluster.core: the bytes a peer node sends over a cluster connection, consumed the way
-- skynet consumes them. The input is the TCP stream: packets framed by a 2-byte big-endian length
-- (gate/netpack and socket.header split it the same way; a truncated last frame is left unread,
-- as the gate would wait for more data). The same stream is fed to both consumers:
--   * service/clusteragent.lua dispatch_request: cluster.unpackrequest on each packet, multi-part
--     requests reassembled with cluster.append/cluster.concat, and the body decoded with
--     skynet.unpack (lua-seri) as the name lookup / the target service would, then freed.
--   * service/clustersender.lua read_response + socketchannel dispatch_by_session:
--     cluster.unpackresponse on each packet, multi-part responses collected per session and
--     joined with cluster.concat, then decoded with skynet.unpack and freed.
-- Every buffer the module hands back (return_buffer / lconcat skynet_malloc) is released here
-- (cluster.append frees it, or free() after the decode), so nothing outlives the input.
local data = ...
local cluster = require "skynet.cluster.core"
local seri = require "seri"
local h = require "fuzzhelper"

local frames = {}
local pos, len = 1, #data
while pos + 1 <= len do
	local sz = data:byte(pos) * 256 + data:byte(pos + 1)
	if pos + 1 + sz > len then break end
	frames[#frames + 1] = data:sub(pos + 2, pos + 1 + sz)
	pos = pos + 2 + sz
end

-- decode a (msg, sz) buffer owned by us, then free it (skynet.unpack + skynet.trash)
local function consume(msg, sz)
	if type(msg) == "userdata" then
		pcall(seri.unpack, msg, sz)
		h.free(msg)
	elseif type(msg) == "string" then
		pcall(seri.unpack, msg)
	end
end

-- clusteragent.lua dispatch_request
local large_request = {}
local tracetag
local function dispatch_request(addr, session, msg, sz, padding, is_push)
	if session == nil then
		tracetag = addr -- trace packet
		return
	end
	if padding then
		local req = large_request[session] or { addr = addr, is_push = is_push, tracetag = tracetag }
		tracetag = nil
		large_request[session] = req
		cluster.append(req, msg, sz)
		return
	end
	local req = large_request[session]
	if req then
		tracetag = req.tracetag
		large_request[session] = nil
		cluster.append(req, msg, sz)
		msg, sz = cluster.concat(req)
		addr = req.addr
	end
	tracetag = nil
	if not msg then return end
	if addr ~= 0 and type(addr) == "string" then cluster.isname(addr) end
	consume(msg, sz)
end

for _, f in ipairs(frames) do
	-- the gate forwards (lightuserdata, size); use an exact-size copy so a read past the end of
	-- the packet is visible (a Lua string would hide it behind its trailing NUL).
	local p, n = h.buf(f)
	local r = table.pack(pcall(cluster.unpackrequest, p, n))
	h.free(p)
	if r[1] then dispatch_request(table.unpack(r, 2, r.n)) end
end

-- clustersender.lua read_response + socketchannel.lua dispatch_by_session
local result_data = {}
for _, f in ipairs(frames) do
	local ok, session, result_ok, rdata, padding = pcall(cluster.unpackresponse, f)
	if ok and session then
		if padding and result_ok then
			local t = result_data[session] or {}
			result_data[session] = t
			t[#t + 1] = rdata
		else
			local t = result_data[session]
			result_data[session] = nil
			if result_ok and t then
				t[#t + 1] = rdata
				local cok, msg, sz = pcall(cluster.concat, t)
				if cok then consume(msg, sz) end
			elseif result_ok then
				consume(rdata)
			end
		end
	end
end
