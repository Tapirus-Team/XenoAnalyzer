--!strict
-- Window half: palette command opens the Harness TUI in a new terminal tab.

local function quote(value: string): string
	local escaped = string.gsub(value, '"', '\\"')
	return '"' .. escaped .. '"'
end

local function launch(cx: WindowCx, workspace: string?)
	local command = "xa harness ui"
	if workspace ~= nil and workspace ~= "" then
		command = command .. " --ws " .. quote(workspace)
	end
	local pane = cx.layout:new_tab({ command = command })
	if pane == nil then
		cx:toast("error", "Cannot open XenoAnalyzer Harness", "Ensure `xa` is on PATH and the harness plugin is enabled")
	end
end

local function choose_workspace(cx: WindowCx)
	cx.hosts:send(nil, { action = "list" }):next(function(reply, err, next_cx)
		local ctx = next_cx or cx
		if err then
			launch(ctx, nil)
			return
		end
		local items: { any } = {}
		if type(reply) == "table" and type(reply.workspaces) == "table" then
			for _, row in reply.workspaces do
				if type(row) == "table" and type(row.path) == "string" then
					local detail = tostring(row.route or "")
					if detail == "" then
						detail = tostring(row.sample or "")
					end
					table.insert(items, {
						label = tostring(row.name or row.path),
						description = detail,
						path = row.path,
					})
				end
			end
		end
		if #items == 0 then
			launch(ctx, nil)
			return
		end
		ctx:pick({ title = "Open XenoAnalyzer workspace", items = items }):next(function(item, pick_err, pick_cx)
			local pick_ctx = pick_cx or ctx
			if pick_err or type(item) ~= "table" or type(item.path) ~= "string" then
				return
			end
			launch(pick_ctx, item.path)
		end)
	end)
end

tern.command({
	id = "open",
	title = "Open XenoAnalyzer Harness",
	description = "Run `xa harness ui` in a new terminal tab",
	icon = "terminal",
	keys = { "ctrl+alt+shift+z" },
	run = choose_workspace,
})
