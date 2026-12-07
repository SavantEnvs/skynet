-- skynet.mongo.driver reply + bson.decode: a MongoDB OP_MSG reply as mongo.lua reads it off the
-- socket, then the BSON document inside it decoded into Lua tables.
local data = ...
local driver = require "skynet.mongo.driver"
local bson = require "bson"
-- mongo.lua calls driver.length on exactly the 4 length bytes it read from the socket
if #data >= 4 then pcall(driver.length, data:sub(1, 4)) end
local ok, succ, id, doc = pcall(driver.reply, data)
if ok and succ and doc then
	local ok2, t = pcall(bson.decode, doc)
	-- data (the string doc points into) stays alive as a local until here
	if ok2 and type(t) == "table" then
		for k, v in pairs(t) do local _ = tostring(k), tostring(v) end
	end
end
