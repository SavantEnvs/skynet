-- mayhem/tests/mayhem_runtests.lua: start service of mayhem/tests/config.test.
-- Runs each offline upstream test as its own service (an assert at load time or inside its
-- skynet.start function makes skynet.newservice raise), logs "MAYHEM-TEST ok|not ok <name>",
-- then stops the node with skynet.abort() (as examples/abort.lua does).
local skynet = require "skynet"
require "skynet.manager"	-- skynet.abort

-- scripts that call skynet.start: launched as services
local SERVICES = { "testsha", "testcrypt", "testunpackn" }
-- scripts with no skynet.start (plain chunks): run inside this service
local CHUNKS = { "testbson" }

-- Results go straight to stdout, flushed: skynet.error goes through the logger service, whose
-- queued lines are lost when skynet.abort() stops the node.
local function say(line)
	io.stdout:write(line, "\n")
	io.stdout:flush()
end

local function report(name, ok, err)
	if ok then
		say("MAYHEM-TEST ok " .. name)
	else
		say("MAYHEM-TEST not ok " .. name .. ": " .. tostring(err))
	end
end

skynet.start(function()
	for _, name in ipairs(SERVICES) do
		report(name, pcall(skynet.newservice, name))
	end
	for _, name in ipairs(CHUNKS) do
		local f, err = loadfile("./test/" .. name .. ".lua")
		if f then
			report(name, pcall(f))
		else
			report(name, false, err)
		end
	end
	say("MAYHEM-TEST done")
	skynet.abort()
end)
