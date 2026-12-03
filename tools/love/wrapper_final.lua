-- Slotbound launcher shim (Android/desktop): provides the game's native Sb* helpers
-- in pure Lua through an ffi.C proxy, then runs the original main chunk.
local okffi, ffi = pcall(require, "ffi")
if okffi and ffi then
  local realC = ffi.C
  local okapi, api = pcall(require, "luck_native")
  if okapi and api then
    ffi.C = setmetatable({}, {
      __index = function(_, k)
        local v = api[k]
        if v ~= nil then return v end
        local ok, cv = pcall(function() return realC[k] end)
        if ok then return cv end
        return nil
      end,
    })
  end
end

local chunk, err = love.filesystem.load("main_real.lua")
if not chunk then
  error(tostring(err))
end
local ok, e = xpcall(chunk, debug.traceback)
if not ok then
  error(tostring(e), 0)
end
