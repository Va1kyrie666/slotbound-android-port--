local M = {}
setmetatable(M, {
  __index = function(t, k)
    local fn = function() return true end
    rawset(t, k, fn)
    return fn
  end,
})
function M.verify() return true end
return M
