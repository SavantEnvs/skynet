-- Known-answer / round-trip tests for skynet's C Lua modules, run by mayhem/test.sh through
-- mayhem/build/selftest. Prints one "ok <name>" or "not ok <name>: <why>" line per test.
local crypt = require "skynet.crypt"
local cluster = require "skynet.cluster.core"
local netpack = require "skynet.netpack"
local seri = require "seri"
local bson = require "bson"
local driver = require "skynet.mongo.driver"
local sproto = require "sproto"
local h = require "fuzzhelper"

local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function eq(a, b, what)
	if a ~= b then error(string.format("%s: expected %q, got %q", what or "value", tostring(b), tostring(a)), 2) end
end
local function test(name, f)
	local ok, err = pcall(f)
	if ok then print("ok " .. name) else print("not ok " .. name .. ": " .. tostring(err)) end
end

test("crypt_base64", function()
	eq(crypt.base64encode("hello"), "aGVsbG8=")
	eq(crypt.base64encode("skynet!"), "c2t5bmV0IQ==")
	eq(crypt.base64decode("aGVsbG8="), "hello")
	eq(crypt.base64decode("c2t5bmV0IQ=="), "skynet!")
end)
test("crypt_hex", function()
	eq(crypt.hexencode("\1\2\255A"), "0102ff41")
	eq(crypt.hexdecode("0102ff41"), "\1\2\255A")
end)
test("crypt_sha1", function()
	eq(hex(crypt.sha1("abc")), "a9993e364706816aba3e25717850c26c9cd0d89d")
	eq(hex(crypt.hmac_sha1("key", "The quick brown fox jumps over the lazy dog")),
		"de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9")
end)
test("crypt_des", function()
	local key = "12345678"
	local c = crypt.desencode(key, "hello skynet")
	eq(#c, 16, "ciphertext length")
	eq(crypt.desdecode(key, c), "hello skynet")
	local c2 = crypt.desencode(key, "abc", crypt.padding.pkcs7)
	eq(crypt.desdecode(key, c2, crypt.padding.pkcs7), "abc")
end)
test("crypt_dh", function()
	local a, b = "\1\2\3\4\5\6\7\8", "\8\7\6\5\4\3\2\1"
	local A, B = crypt.dhexchange(a), crypt.dhexchange(b)
	eq(#A, 8, "dh public length")
	eq(crypt.dhsecret(A, b), crypt.dhsecret(B, a), "shared secret")
	eq(crypt.xor_str("abcd", "\1"), "`cbe")
end)
test("seri_roundtrip", function()
	local p, n = seri.pack(42, "str", true, { x = 1, [1] = "a", sub = { 3.5 } })
	local a, b, c, t = seri.unpack(p, n)
	h.free(p)
	eq(a, 42) eq(b, "str") eq(c, true)
	eq(t.x, 1) eq(t[1], "a") eq(t.sub[1], 3.5)
end)
test("cluster_request", function()
	local msg, sz = seri.pack("ping", 7)
	local req = cluster.packrequest(3, 99, msg, sz)
	eq(req:byte(1) * 256 + req:byte(2), #req - 2, "length header")
	local addr, session, m, s, padding = cluster.unpackrequest(req:sub(3))
	eq(addr, 3, "addr") eq(session, 99, "session") eq(padding, nil, "padding")
	local x, y = seri.unpack(m, s)
	eq(x, "ping") eq(y, 7)
	local msg2, sz2 = seri.pack("hi")
	local req2 = cluster.packrequest("svc", 5, msg2, sz2)
	local addr2, session2 = cluster.unpackrequest(req2:sub(3))
	eq(addr2, "svc") eq(session2, 5)
	eq(select("#", pcall(cluster.unpackrequest, "")) >= 1 and not pcall(cluster.unpackrequest, ""), true, "empty rejected")
end)
test("cluster_response", function()
	local resp = cluster.packresponse(12, true, "result")
	local session, ok, msg = cluster.unpackresponse(resp:sub(3))
	eq(session, 12) eq(ok, true) eq(msg, "result")
	local e = cluster.packresponse(13, false, "boom")
	local s2, ok2, m2 = cluster.unpackresponse(e:sub(3))
	eq(s2, 13) eq(ok2, false) eq(m2, "boom")
end)
test("netpack_framing", function()
	local p1, n1 = netpack.pack("hello")
	eq(n1, 7)
	local s1 = netpack.tostring(p1, n1)
	eq(s1, "\0\5hello")
	local m, sz = h.sockmsg(h.DATA, 1, "\0\3abc\0\2xy\0\4pa")
	local q, typ = netpack.filter(nil, m, sz)
	h.free(m)
	eq(typ, "more")
	local got = {}
	for fd, p, n in netpack.pop, q do got[#got + 1] = fd .. ":" .. netpack.tostring(p, n) end
	eq(table.concat(got, ","), "1:abc,1:xy")
	local m2, sz2 = h.sockmsg(h.DATA, 1, "rt")
	local _, typ2, fd2, p2, n2 = netpack.filter(q, m2, sz2)
	h.free(m2)
	eq(typ2, "data") eq(fd2, 1) eq(netpack.tostring(p2, n2), "part")
	netpack.clear(q)
end)
test("bson_mongo", function()
	local doc = bson.encode({ name = "skynet", n = 3, list = { 1, 2 } })
	local t = bson.decode(doc)
	eq(t.name, "skynet") eq(t.n, 3) eq(t.list[2], 2)
	local req = driver.op_msg(77, 0, doc)
	local len = string.unpack("<i4", req)
	eq(len, #req, "op_msg length")
	-- a reply is the same wire layout; reply() takes it without the 4-byte length
	local body = req:sub(5)
	local ok, id, d = driver.reply(body)
	eq(ok, true, "reply ok")
	eq(id, 0, "response_to")
	local r = bson.decode(d)
	eq(r.name, "skynet")
end)
test("sproto_roundtrip", function()
	local sp = sproto.new(h.bundle())
	local person = { name = "Alice", id = 10000, phone = { { number = "123", type = 1 } },
		admin = true, money = 3.14, tags = { "a", "b" } }
	local code = sp:encode("Person", person)
	local back = sp:decode("Person", code)
	eq(back.name, "Alice") eq(back.id, 10000) eq(back.phone[1].number, "123")
	eq(back.admin, true) eq(back.money, 3.14) eq(back.tags[2], "b")
	local packed = sproto.pack(code)
	eq(sproto.unpack(packed), code, "pack/unpack")
	local d = sp:pdecode("Person", packed)
	eq(d.name, "Alice")
	-- the 0-pack example from lualib-src/sproto/README.md
	local raw = "\x08\0\0\0\x03\0\x02\0\x19\0\0\0\xaa\x01\0\0"
	eq(hex(sproto.pack(raw)), "51080302" .. "3119aa01", "0-pack")
	eq(sproto.unpack(sproto.pack(raw)), raw, "0-unpack")
end)
test("sprotoparser", function()
	local bin = require("sprotoparser").parse(".foo { x 0 : integer\n s 1 : string }", "t")
	local sp = sproto.new(bin)
	local v = sp:decode("foo", sp:encode("foo", { x = -5, s = "q" }))
	eq(v.x, -5) eq(v.s, "q")
	eq(pcall(require("sprotoparser").parse, ".foo { x 0 : nosuchtype }", "t"), false, "bad schema rejected")
end)
