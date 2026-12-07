-- Generates the committed seed corpora (mayhem/<target>/testsuite/) by running skynet's own
-- encoders: mayhem/build/selftest mayhem/tests/gen_seeds.lua <outdir>
local out = ...
local crypt = require "skynet.crypt"
local cluster = require "skynet.cluster.core"
local netpack = require "skynet.netpack"
local seri = require "seri"
local bson = require "bson"
local driver = require "skynet.mongo.driver"
local sproto = require "sproto"
local h = require "fuzzhelper"

local function put(target, name, data)
	os.execute("mkdir -p " .. out .. "/" .. target .. "/testsuite")
	local f = assert(io.open(out .. "/" .. target .. "/testsuite/" .. name, "wb"))
	f:write(data) f:close()
end

-- cluster: the byte stream a peer sends (2-byte big-endian framed packets, as written to the
-- socket by packrequest/packresponse), see drivers/cluster.lua
local function req(addr, session, ...)
	local p, n = seri.pack(...)
	return cluster.packrequest(addr, session, p, n)
end
local function stream(first, _, parts)
	return first .. (parts and table.concat(parts) or "")
end
local function frame(body) return string.pack(">s2", body) end
put("cluster", "req_number", req(1, 1, "ping", 1))
put("cluster", "req_string", req("service", 2, "hello", { a = 1 }))
put("cluster", "req_name", req(0, 3, "clustername"))
put("cluster", "req_multi", stream(req(3, 4, string.rep("x", 0x8100))))
put("cluster", "req_multi_string", stream(req("svc", 5, string.rep("y", 0x8100))))
local p, n = seri.pack("push", 1)
put("cluster", "push_number", cluster.packpush(6, 10, p, n))
p, n = seri.pack("bigpush", string.rep("p", 0x8100))
put("cluster", "push_multi", stream(cluster.packpush("svc", 11, p, n)))
put("cluster", "trace_req", cluster.packtrace("tag") .. req(7, 12, "traced"))
-- a small hand-built multi-part request: header (type 1, addr, session, size) + 2 parts
p, n = seri.pack("small", 42)
local payload = netpack.tostring(p, n)
local half = #payload // 2
put("cluster", "req_multi_small", frame(string.pack("<BI4I4I4", 1, 8, 13, #payload))
	.. frame(string.pack("<BI4", 2, 13) .. payload:sub(1, half))
	.. frame(string.pack("<BI4", 3, 13) .. payload:sub(half + 1)))
local function resp(session, ok, ...)
	local q, m = seri.pack(...)
	return cluster.packresponse(session, ok, q, m)
end
put("cluster", "resp_ok", resp(7, true, "result", { 1, 2 }))
put("cluster", "resp_err", cluster.packresponse(8, false, "error"))
put("cluster", "resp_multi", table.concat(resp(9, true, string.rep("z", 0x8100))))
put("cluster", "mixed", req(1, 1, "ping") .. resp(7, true, "pong") .. cluster.packtrace("t")
	.. req("svc", 2, { k = "v" }))

-- netpack: records { op, len, payload } (see drivers/netpack.lua)
local function rec(op, s) return string.char(op, #s) .. s end
put("netpack", "two_packets", rec(1, "\0\3abc\0\2xy"))
put("netpack", "split", rec(1, "\0\5he") .. rec(1, "llo"))
put("netpack", "split_header", rec(2, "\0") .. rec(2, "\4abcd") .. rec(2 | 8, ""))
put("netpack", "close_mid", rec(3, "\0\9abc") .. rec(3 | 8, "") .. rec(3, "\0\1z"))
put("netpack", "multi_fd", rec(0, "\0\4ab") .. rec(1, "\0\2cd") .. rec(0, "cd") .. rec(1 | 12, "err"))

-- seri
local function seri_s(...) return netpack.tostring(seri.pack(...)) end
put("seri", "scalars", seri_s(1, -1, 0x7fffffffffffffff, 3.5, true, false, nil, "str"))
put("seri", "table", seri_s({ 1, 2, 3, x = { y = { z = "deep" } }, [10] = false }))
put("seri", "long_string", seri_s(string.rep("s", 300), string.rep("t", 70000)))
put("seri", "array", seri_s({ "a", "b", { 1.5, 2.5 } }))

-- mongo: OP_MSG reply bodies (the wire message minus its 4-byte length)
local function reply(t) return driver.op_msg(1, 0, bson.encode(t)):sub(5) end
put("mongo", "simple", reply { ok = 1, n = 3 })
put("mongo", "types", reply { s = "str", i = 42, big = 0x100000000, d = 1.5, b = true,
	arr = { 1, "two", { three = 3 } }, sub = { x = { y = {} } },
	date = bson.date(1700000000), ts = bson.timestamp(1, 2), re = bson.regex("^a", "i"),
	bin = bson.binary("\0\1\2"), oid = bson.objectid(), i64 = bson.int64(7) })
put("mongo", "cursor", reply { cursor = { firstBatch = { { _id = 1, v = "a" }, { _id = 2 } }, id = bson.int64(0), ns = "db.c" }, ok = 1 })

-- crypt: key(8) .. payload
put("crypt", "des", "12345678" .. crypt.desencode("12345678", "hello world"))
put("crypt", "base64", crypt.base64encode("login:user@server"))
put("crypt", "hex", crypt.hexencode("\1\2\3\4\5\6\7\8\9"))
put("crypt", "dh", crypt.dhexchange("\1\2\3\4\5\6\7\8") .. "abcdefgh")

-- sproto: messages against mayhem/harnesses/schema.sproto
local s = sproto.new(h.bundle())
local person = { name = "Alice", id = 1, email = "a@b", phone = { { number = "1", type = 2 } },
	admin = true, score = 2.5, money = 1.25, blob = "\0\1", tags = { "x", "y" }, nums = { 1, -2, 0x100000000 },
	flags = { true, false }, reals = { 0.5 } }
put("sproto_decode", "person", s:encode("Person", person))
put("sproto_decode", "person_packed", s:pencode("Person", person))
put("sproto_decode", "book", s:encode("AddressBook", { person = { [1] = person, [7] = { name = "Bob", id = 7 } },
	others = { person }, kv = { ["1"] = { number = "1", type = 3 } } }))
local host = s:host "package"
local sender = host:attach(s)
put("sproto_decode", "request_get", sender("get", { what = "all" }, 1))
put("sproto_decode", "request_set", sender("set", { who = person }, 2))
put("sproto_decode", "request_quit", sender("quit"))

-- sproto_bundle / sprotoparser: schema text and its compiled bundle
local f = assert(io.open("mayhem/harnesses/schema.sproto")) local text = f:read "a" f:close()
f = assert(io.open("test/sharemap.sp")) local text2 = f:read "a" f:close()
local parser = require "sprotoparser"
put("sproto_bundle", "schema", parser.parse(text))
put("sproto_bundle", "sharemap", parser.parse(text2))
put("sproto_bundle", "small", parser.parse(".a { x 0 : integer\n y 1 : *string\n z 2 : integer(3) }\nfoo 1 { request { a 0 : a } response a }"))
put("sprotoparser", "schema.sproto", text)
put("sprotoparser", "sharemap.sp", text2)
put("sprotoparser", "small.sproto", ".a { x 0 : integer\n y 1 : *string\n z 2 : integer(3)\n b 3 : binary }\n.b { m 0 : *a(x) }\nfoo 1 { request { a 0 : a } response a }\nbar 2 { response nil }\n")
print("seeds written to " .. out)
