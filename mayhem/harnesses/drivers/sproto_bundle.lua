-- sproto.core newproto: a binary sproto schema bundle (what sprotoloader / sharedata ship) loaded
-- with sproto_create, then walked with querytype / protocol / default / dumpproto.
local data = ...
local core = require "sproto.core"
local sp = core.newproto(data)
if not sp then return end
for _, name in ipairs { "package", "Person", "AddressBook", "Phone", "foobar", "a", "" } do
	local ok, st = pcall(core.querytype, sp, name)
	if ok and st then
		pcall(core.default, st)
		pcall(core.decode, st, data)
	end
end
for tag = 0, 4 do
	local ok, name, req, resp = pcall(core.protocol, sp, tag)
	if ok and name then
		pcall(core.protocol, sp, name)
		if req then pcall(core.default, req) end
		if resp then pcall(core.default, resp) end
	end
end
core.deleteproto(sp)
