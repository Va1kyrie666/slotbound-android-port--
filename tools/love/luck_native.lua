-- Pure-Lua implementation of the exe's native luck/pity API (SbLuck*), exposed through ffi.C.
-- Signatures from the game's own ffi.cdef (SbLuckAbi returns 1 for this build).

local M = {}

local ABI = 1

local function num(v)
  local n = tonumber(v)
  if n == nil then return 0 end
  return n
end

local function clamp01(x)
  if x ~= x then return 0 end
  if x < 0 then return 0 end
  if x > 1 then return 1 end
  return x
end

-- cdata-safe field access (the exact struct type varies between callers)
local function setf(state, field, value)
  if state == nil then return end
  pcall(function() state[field] = value end)
end

local function getf(state, field)
  if state == nil then return 0 end
  local ok, v = pcall(function() return state[field] end)
  if ok and v ~= nil then return num(v) end
  return 0
end

function M.SbLuckAbi(pitySize)
  return ABI
end

-- Natural win probability for the upcoming spin, nudged by the current streak.
function M.SbLuckChance(wave, streak, used, earned, maxPermanent, chances, count)
  local n = math.min(num(count), 6)
  local best, sum = 0, 0
  for i = 0, n - 1 do
    local ok, v = pcall(function() return chances[i] end)
    local p = clamp01(ok and num(v) or 0)
    if p > best then best = p end
    sum = sum + p
  end
  local base = best
  if base <= 0 then base = clamp01(sum) end
  local s = num(streak)
  if s > 0 then
    base = clamp01(base * (1 + math.min(s, 8) * 0.02))
  end
  return base
end

-- Weighted pick among candidate indices.
function M.SbLuckChoose(weights, weightCount, candidateWeights, count, roll)
  local n = num(count)
  if n <= 0 then return 0 end
  local total = 0
  local ws = {}
  for i = 0, n - 1 do
    local ok, v = pcall(function() return candidateWeights[i] end)
    local w = ok and num(v) or 0
    if w < 0 then w = 0 end
    ws[i] = w
    total = total + w
  end
  if total <= 0 then return 0 end
  local r = clamp01(num(roll)) * total
  local acc = 0
  for i = 0, n - 1 do
    acc = acc + ws[i]
    if r <= acc then return i end
  end
  return n - 1
end

function M.SbPityReset(state)
  setf(state, "missedWaves", 0)
  setf(state, "currentWave", 0)
  setf(state, "currentWavePresent", 0)
  setf(state, "currentWaveHadSpin", 0)
  setf(state, "currentWaveWon", 0)
  setf(state, "guaranteePending", 0)
end

function M.SbPityImport(state, missed, pending, current, present, hadSpin, won)
  setf(state, "missedWaves", num(missed))
  setf(state, "guaranteePending", (num(pending) ~= 0) and 1 or 0)
  setf(state, "currentWave", num(current))
  setf(state, "currentWavePresent", (num(present) ~= 0) and 1 or 0)
  setf(state, "currentWaveHadSpin", (num(hadSpin) ~= 0) and 1 or 0)
  setf(state, "currentWaveWon", (num(won) ~= 0) and 1 or 0)
  return 1
end

local PITY_WAVES = 4

local function finishWave(state)
  if getf(state, "currentWavePresent") ~= 0 and getf(state, "currentWaveHadSpin") ~= 0
     and getf(state, "currentWaveWon") == 0 then
    setf(state, "missedWaves", getf(state, "missedWaves") + 1)
  end
  setf(state, "currentWavePresent", 0)
  setf(state, "currentWaveHadSpin", 0)
  setf(state, "currentWaveWon", 0)
  if getf(state, "missedWaves") >= PITY_WAVES then
    setf(state, "guaranteePending", 1)
  end
end

function M.SbPityNote(state, wave, won, excluded)
  if num(excluded) ~= 0 then return 0 end
  local w = num(wave)
  if w ~= getf(state, "currentWave") then
    if getf(state, "currentWavePresent") ~= 0 then
      finishWave(state)
    end
    setf(state, "currentWave", w)
    setf(state, "currentWavePresent", 1)
    setf(state, "currentWaveHadSpin", 0)
    setf(state, "currentWaveWon", 0)
  end
  setf(state, "currentWaveHadSpin", 1)
  if num(won) ~= 0 then
    setf(state, "currentWaveWon", 1)
  end
  return 1
end

function M.SbPityFinish(state, wave)
  if getf(state, "currentWavePresent") ~= 0 then
    finishWave(state)
  end
  return getf(state, "guaranteePending")
end

function M.SbPityEligible(state, wave, excluded, alreadyForced)
  if num(excluded) ~= 0 or num(alreadyForced) ~= 0 then return 0 end
  if getf(state, "guaranteePending") == 0 then return 0 end
  if getf(state, "currentWavePresent") ~= 0 and num(wave) == getf(state, "currentWave")
     and getf(state, "currentWaveWon") ~= 0 then
    return 0
  end
  return 1
end

function M.SbPityForce(state, futureSpins, roll)
  if getf(state, "guaranteePending") == 0 then return 0 end
  setf(state, "guaranteePending", 0)
  setf(state, "missedWaves", 0)
  return 1
end

-- Diagnostics the game optionally calls; harmless stubs.
local okffi, ffi = pcall(require, "ffi")
local blocks = {}
local function stub(...) return 0 end
for _, name in ipairs({
  "SbStoveAbi", "SbDiagGlobalMemoryStatus", "SbDiagEnumModules", "SbDiagCurrentProcess",
  "SbDiagModuleFileName", "SbDiagWindowsDirectory", "SbDiagCurrentThreadId",
  "SbDiagFree", "SbDiagMachineId", "SbDiagUptime", "SbDiagSleep", "SbDiagQuery",
}) do
  M[name] = stub
end

function M.SbDiagAlloc(size)
  local n = tonumber(size) or 0
  if n < 4096 then n = 4096 end
  if okffi and ffi then
    local ok, buf = pcall(ffi.new, "uint8_t[?]", n)
    if ok and buf then
      blocks[#blocks + 1] = buf
      return buf
    end
  end
  return 0
end

function M.SbDiagFree(ptr)
  return 0
end

return M
