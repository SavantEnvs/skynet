-- skynet.crypt: the login handshake helpers loginserver.lua applies to client bytes
-- (base64/hex decode, DES decrypt with padding check, DH exchange, HMAC).
local data = ...
local crypt = require "skynet.crypt"
pcall(crypt.base64decode, data)
pcall(crypt.hexdecode, data)
local key = data:sub(1, 8)
local rest = data:sub(9)
pcall(crypt.desdecode, key, rest)
pcall(crypt.desdecode, key, rest, crypt.padding.iso7816_4)
pcall(crypt.desdecode, key, rest, crypt.padding.pkcs7)
pcall(crypt.dhexchange, key)
pcall(crypt.dhsecret, key, rest:sub(1, 8))
pcall(crypt.hmac64, key, rest:sub(1, 8))
pcall(crypt.hmac64_md5, key, rest:sub(1, 8))
pcall(crypt.hmac_hash, key, rest)
pcall(crypt.xor_str, rest, key)
