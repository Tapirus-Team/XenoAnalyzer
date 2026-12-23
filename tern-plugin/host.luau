--!strict
-- Host half: lists XenoAnalyzer workspaces for the Tern window command.

local function env(name: string): string
	return tern.getenv(name) or ""
end

local function home(): string
	return env("USERPROFILE") ~= "" and env("USERPROFILE") or (env("HOME") ~= "" and env("HOME") or "")
end

local function normalize(path: string): string
	local slashed = string.gsub(path, "\\", "/")
	return (string.gsub(slashed, "/+$", ""))
end

local function workspaces_root(): string?
	local override = env("XA_WORKSPACES")
	if override ~= "" then
		return normalize(override)
	end
	local home_dir = normalize(home())
	if home_dir == "" then
		return nil
	end
	local repo = normalize(env("XA_HOME") ~= "" and env("XA_HOME") or (home_dir .. "/XenoAnalyzer"))
	return repo .. "/workspaces"
end

local function read_manifest(path: string): any?
	local ok, text = pcall(tern.fs.read, path)
	if not ok then
		return nil
	end
	local decoded, data = pcall(tern.json.decode, text)
	if not decoded or type(data) ~= "table" then
		return nil
	end
	return data
end

local function route_of(manifest: any): string?
	for _, stage in manifest.stages or {} do
		if type(stage) == "table" and (stage.id == "triage" or stage.id == "triage:dump") then
			local data = stage.data
			if type(data) == "table" and type(data.recommended_route) == "string" then
				return data.recommended_route
			end
		end
	end
	return nil
end

local function list_workspaces(): { any }
	local root = workspaces_root()
	if root == nil or not tern.fs.exists(root) then
		return {}
	end
	local rows: { any } = {}
	local ok, names = pcall(tern.fs.list, root)
	if not ok or type(names) ~= "table" then
		return rows
	end
	for _, name in names do
		local dir = root .. "/" .. name
		local manifest = read_manifest(dir .. "/manifest.json")
		if manifest ~= nil then
			local sample = manifest.sample
			local sample_name = type(sample) == "table" and tostring(sample.name or "") or ""
			table.insert(rows, {
				name = tostring(name),
				path = dir,
				sample = sample_name,
				route = route_of(manifest) or "",
				stages = type(manifest.stages) == "table" and #manifest.stages or 0,
			})
		end
	end
	table.sort(rows, function(a, b)
		return tostring(a.name) > tostring(b.name)
	end)
	return rows
end

tern.on("message", function(ev, _cx)
	local data = ev.data
	if type(data) == "table" and data.action == "list" then
		return { ok = true, workspaces = list_workspaces() }
	end
	return { ok = false, error = "unknown action" }
end)
