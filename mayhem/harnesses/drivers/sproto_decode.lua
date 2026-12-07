-- sproto.core unpack + decode: a client's sproto message (0-packed) decoded against a fixed
-- schema (mayhem/harnesses/schema.sproto), as sproto.lua's host:dispatch does.
local data = ...
local sproto = require "sproto"
local h = require "fuzzhelper"
local sp = sproto.new(h.bundle())
local host = sp:host "package"
pcall(host.dispatch, host, data)
local ok, unpacked = pcall(sproto.unpack, data)
for _, t in ipairs { "AddressBook", "Person", "package" } do
	pcall(sp.decode, sp, t, data)
	if ok then pcall(sp.decode, sp, t, unpacked) end
end
pcall(sp.request_decode, sp, "set", data)
pcall(sp.response_decode, sp, "get", data)
