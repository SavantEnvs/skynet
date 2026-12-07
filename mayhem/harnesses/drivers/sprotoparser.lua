-- sprotoparser.parse (lualib/sprotoparser.lua, lpeg) -> sproto.core newproto: .sproto schema
-- text compiled to a bundle and loaded, as sprotoloader does with schema files.
local data = ...
local parser = require "sprotoparser"
local core = require "sproto.core"
local ok, bin = pcall(parser.parse, data, "fuzz.sproto")
if ok and type(bin) == "string" then
	local sp = core.newproto(bin)
	if sp then
		pcall(core.querytype, sp, "package")
		pcall(core.protocol, sp, 1)
		core.deleteproto(sp)
	end
end
