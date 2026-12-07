/*
 * Shared driver for the skynet fuzz targets.
 *
 * skynet's parsers are C Lua modules (lualib-src/) that the framework calls from Lua with bytes
 * received from the network. Each target is this file compiled with -DDRIVER_HEADER="<x>.h", a
 * generated header holding one Lua driver script (mayhem/harnesses/drivers/<target>.lua). Per input
 * we create a fresh lua_State, preload the real skynet modules (luaL_requiref through
 * package.preload, exactly as `require` would load luaclib/*.so), and lua_pcall the driver with
 * the input. Lua errors are the modules' normal rejection of bad input (luaL_error), so they are
 * ignored; ASan/UBSan findings in the module C code are the bugs.
 *
 * Nothing survives an input except g_bundle: the compiled sproto schema built once in
 * LLVMFuzzerInitialize from the embedded schema text; it is only ever read.
 *
 * With -DSELFTEST this file is the functional test runner instead: main(argv[1]) runs a Lua test
 * script (mayhem/tests/*.lua) against the same modules, built with normal flags.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "skynet_socket.h"
#include "lua-seri.h"

#include "embedded_lua.h" /* generated: sproto.lua, sprotoparser.lua, schema text */
#ifdef DRIVER_HEADER
#include DRIVER_HEADER /* generated: driver_lua[], driver_lua_len */
#endif

int luaopen_skynet_cluster_core(lua_State *L);
int luaopen_skynet_netpack(lua_State *L);
int luaopen_skynet_mongo_driver(lua_State *L);
int luaopen_bson(lua_State *L);
int luaopen_skynet_crypt(lua_State *L);
int luaopen_sproto_core(lua_State *L);
int luaopen_lpeg(lua_State *L);

static char *g_bundle;
static size_t g_bundle_len;

/* --- fuzzhelper: small C helpers the Lua drivers need ------------------------------------- */

/* buf(str) -> lightuserdata, size : an exact-size malloc copy, so an over-read past the end is
 * visible to ASan (a Lua string always carries a hidden trailing NUL). Free with free(p). */
static int h_buf(lua_State *L) {
	size_t sz;
	const char *s = luaL_checklstring(L, 1, &sz);
	char *p = malloc(sz);
	if (sz) memcpy(p, s, sz);
	lua_pushlightuserdata(L, p);
	lua_pushinteger(L, (lua_Integer)sz);
	return 2;
}

static int h_free(lua_State *L) {
	free(lua_touserdata(L, 1));
	return 0;
}

/* sockmsg(type, id, str) -> lightuserdata msg, size : a struct skynet_socket_message as
 * skynet_socket.c:forward_message builds it. DATA carries a malloc'd buffer (ud = its size), which
 * netpack.filter frees; the other types carry their payload inline after the struct
 * (buffer == NULL). The message itself is freed by the caller with free(msg). */
static int h_sockmsg(lua_State *L) {
	int type = (int)luaL_checkinteger(L, 1);
	int id = (int)luaL_checkinteger(L, 2);
	size_t sz;
	const char *s = luaL_checklstring(L, 3, &sz);
	struct skynet_socket_message *m;
	size_t total = sizeof(*m);
	if (type == SKYNET_SOCKET_TYPE_DATA) {
		m = malloc(sizeof(*m));
		m->buffer = malloc(sz);
		memcpy(m->buffer, s, sz);
		m->ud = (int)sz;
	} else {
		total += sz;
		m = malloc(total);
		m->buffer = NULL;
		memcpy(m + 1, s, sz);
		m->ud = 0;
	}
	m->type = type;
	m->id = id;
	lua_pushlightuserdata(L, m);
	lua_pushinteger(L, (lua_Integer)total);
	return 2;
}

static int h_bundle(lua_State *L) {
	if (g_bundle == NULL) return 0;
	lua_pushlstring(L, g_bundle, g_bundle_len);
	return 1;
}

static int luaopen_fuzzhelper(lua_State *L) {
	luaL_Reg l[] = {
		{"buf", h_buf}, {"free", h_free}, {"sockmsg", h_sockmsg}, {"bundle", h_bundle},
		{NULL, NULL},
	};
	luaL_newlib(L, l);
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_DATA); lua_setfield(L, -2, "DATA");
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_CONNECT); lua_setfield(L, -2, "CONNECT");
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_CLOSE); lua_setfield(L, -2, "CLOSE");
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_ACCEPT); lua_setfield(L, -2, "ACCEPT");
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_ERROR); lua_setfield(L, -2, "ERROR");
	lua_pushinteger(L, SKYNET_SOCKET_TYPE_WARNING); lua_setfield(L, -2, "WARNING");
	return 1;
}

/* skynet.core's serializer (lua-seri.c); lua-skynet.c needs a running node, so expose just these. */
static int luaopen_seri(lua_State *L) {
	luaL_Reg l[] = {
		{"pack", luaseri_pack}, {"unpack", luaseri_unpack}, {"unpackn", luaseri_unpackn},
		{NULL, NULL},
	};
	luaL_newlib(L, l);
	return 1;
}

static int load_embedded(lua_State *L, const char *src, size_t len, const char *name) {
	if (luaL_loadbuffer(L, src, len, name) != LUA_OK) return lua_error(L);
	lua_call(L, 0, 1);
	return 1;
}
static int open_sproto_lua(lua_State *L) {
	return load_embedded(L, sproto_lua, sproto_lua_len, "=sproto.lua");
}
static int open_sprotoparser_lua(lua_State *L) {
	return load_embedded(L, sprotoparser_lua, sprotoparser_lua_len, "=sprotoparser.lua");
}

static lua_State *new_state(void) {
	lua_State *L = luaL_newstate();
	luaL_openlibs(L);
	luaL_getsubtable(L, LUA_REGISTRYINDEX, LUA_PRELOAD_TABLE);
	static const luaL_Reg pre[] = {
		{"skynet.cluster.core", luaopen_skynet_cluster_core},
		{"skynet.netpack", luaopen_skynet_netpack},
		{"skynet.mongo.driver", luaopen_skynet_mongo_driver},
		{"bson", luaopen_bson},
		{"skynet.crypt", luaopen_skynet_crypt},
		{"sproto.core", luaopen_sproto_core},
		{"lpeg", luaopen_lpeg},
		{"seri", luaopen_seri},
		{"fuzzhelper", luaopen_fuzzhelper},
		{"sproto", open_sproto_lua},
		{"sprotoparser", open_sprotoparser_lua},
		{NULL, NULL},
	};
	for (const luaL_Reg *r = pre; r->name; r++) {
		lua_pushcfunction(L, r->func);
		lua_setfield(L, -2, r->name);
	}
	lua_pop(L, 1);
	return L;
}

/* Compile the embedded schema text once with the real sprotoparser; the drivers load the bundle
 * with sproto.core.newproto per input. */
static void build_bundle(void) {
	lua_State *L = new_state();
	const char *code = "local text = ...; return require('sprotoparser').parse(text, 'schema.sproto')";
	if (luaL_loadstring(L, code) == LUA_OK) {
		lua_pushlstring(L, schema_sproto, schema_sproto_len);
		if (lua_pcall(L, 1, 1, 0) == LUA_OK && lua_type(L, -1) == LUA_TSTRING) {
			size_t n;
			const char *s = lua_tolstring(L, -1, &n);
			g_bundle = malloc(n);
			memcpy(g_bundle, s, n);
			g_bundle_len = n;
		} else {
			fprintf(stderr, "schema bundle: %s\n", lua_tostring(L, -1));
			abort();
		}
	}
	lua_close(L);
}

#ifndef SELFTEST
int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	build_bundle();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	lua_State *L = new_state();
	if (luaL_loadbuffer(L, (const char *)driver_lua, driver_lua_len, "=driver") != LUA_OK) {
		fprintf(stderr, "driver does not compile: %s\n", lua_tostring(L, -1));
		abort();
	}
	lua_pushlstring(L, (const char *)data, size);
	if (lua_pcall(L, 1, 0, 0) != LUA_OK && getenv("FUZZ_DEBUG"))
		fprintf(stderr, "lua error: %s\n", lua_tostring(L, -1));
	lua_close(L);
	return 0;
}
#else
int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s test.lua [args...]\n", argv[0]);
		return 2;
	}
	build_bundle();
	lua_State *L = new_state();
	lua_createtable(L, argc, 0);
	for (int i = 0; i < argc; i++) {
		lua_pushstring(L, argv[i]);
		lua_rawseti(L, -2, i - 1);
	}
	lua_setglobal(L, "arg");
	int rc = 0;
	if (luaL_loadfile(L, argv[1]) != LUA_OK) {
		fprintf(stderr, "%s\n", lua_tostring(L, -1));
		rc = 1;
	} else {
		for (int i = 2; i < argc; i++) lua_pushstring(L, argv[i]);
		if (lua_pcall(L, argc - 2, 0, 0) != LUA_OK) {
			fprintf(stderr, "%s\n", lua_tostring(L, -1));
			rc = 1;
		}
	}
	lua_close(L);
	return rc;
}
#endif
