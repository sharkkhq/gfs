-- user/gfs/shim/examples/tar.shim/main.lua — POSIX ustar / GNU / PAX `.tar` Archive Shim
-- Built on Ruby's 6-callback Kahlua Shim SDK (`user/gfs/shim/shim.lua`).
-- Tier 0 Read-Only Tree + CAPABILITY_SYMBOLIC_LINKS_READ.
-- Plain English inside and out. Zero arbitrary limits. Strict path-escape rejection.

local shim = rawget(_G, "ruby_shim") or require("shim")

local tar = {}

function tar.read_slice(source, byte_offset, byte_count)
    if byte_count <= 0 then
        return ""
    end
    if type(source) == "string" then
        if byte_offset >= #source then
            return ""
        end
        local stop = math.min(#source, byte_offset + byte_count)
        return string.sub(source, byte_offset + 1, stop)
    end
    return source.read(byte_offset, byte_count) or ""
end

function tar.source_size(source)
    if type(source) == "string" then
        return #source
    end
    return source.size or 0
end

function tar.trim_nul(field)
    local nul = string.find(field, "\0", 1, true)
    if nul then
        return string.sub(field, 1, nul - 1)
    end
    return field
end

function tar.parse_octal_or_base256(field)
    if #field == 0 then
        return 0
    end
    local first = string.byte(field, 1)
    -- GNU base-256 extension for > 8 GiB files (MSB set on byte 0)
    if (first & 0x80) ~= 0 then
        local value = first & 0x7F
        for i = 2, #field do
            value = (value << 8) | string.byte(field, i)
        end
        return value
    end
    local value = 0
    local found_digit = false
    for i = 1, #field do
        local b = string.byte(field, i)
        if b == 0 then
            break
        elseif b == 0x20 or b == 0x09 then
            if found_digit then
                break
            end
        elseif b >= 0x30 and b <= 0x37 then
            found_digit = true
            value = (value * 8) + (b - 0x30)
        else
            return nil
        end
    end
    return value
end

function tar.is_zero_block(block)
    for i = 1, #block do
        if string.byte(block, i) ~= 0 then
            return false
        end
    end
    return true
end

function tar.verify_checksum(block)
    local stored = tar.parse_octal_or_base256(string.sub(block, 149, 156))
    if stored == nil then
        return false
    end
    local sum = 0
    for i = 1, 512 do
        if i >= 149 and i <= 156 then
            sum = sum + 0x20
        else
            sum = sum + string.byte(block, i)
        end
    end
    return sum == stored
end

function tar.parse_pax_records(payload)
    local records = {}
    local pos = 1
    local len = #payload
    while pos <= len do
        local space = string.find(payload, " ", pos, true)
        if not space then
            break
        end
        local rec_len = tonumber(string.sub(payload, pos, space - 1))
        if not rec_len or rec_len <= 0 or (pos + rec_len - 1) > len then
            break
        end
        local body = string.sub(payload, space + 1, pos + rec_len - 1)
        if string.sub(body, -1) == "\n" then
            body = string.sub(body, 1, -2)
        end
        local eq = string.find(body, "=", 1, true)
        if eq then
            local key = string.sub(body, 1, eq - 1)
            local val = string.sub(body, eq + 1)
            records[key] = val
        end
        pos = pos + rec_len
    end
    return records
end

-- Sanitize a tar archive member path into safe directory components.
-- Returns (components_array, is_root_marker) on success, or (nil, "reason") when unsafe!
function tar.split_safe_path(raw_path, volume_info)
    if type(raw_path) ~= "string" or #raw_path == 0 then
        return nil, "empty_path"
    end
    if string.find(raw_path, "\0", 1, true) then
        return nil, "nul_byte"
    end
    -- Reject absolute paths (e.g., "/etc/passwd")
    if string.byte(raw_path, 1) == 0x2F then
        return nil, "absolute_path"
    end

    local components = {}
    local pos = 1
    local len = #raw_path
    local saw_dot = false
    while pos <= len do
        local slash = string.find(raw_path, "/", pos, true)
        local segment = slash and string.sub(raw_path, pos, slash - 1) or string.sub(raw_path, pos)
        if segment == ".." then
            -- Never allow parent traversal anywhere inside an archive path
            return nil, "parent_traversal"
        elseif segment == "." then
            saw_dot = true
        elseif #segment > 0 then
            if shim.validate_component_name(segment, volume_info) ~= shim.STATUS_OK then
                return nil, "invalid_component"
            end
            components[#components + 1] = segment
        end
        if not slash then
            break
        end
        pos = slash + 1
    end

    if #components == 0 then
        if saw_dot then
            return components, true
        end
        return nil, "empty_components"
    end
    return components, false
end

function tar.new_node(state, parent_id, kind, mtime_ns)
    local id = state.next_object_id
    state.next_object_id = id + 1
    local node = {
        object_id            = id,
        parent_object_id     = parent_id,
        kind                 = kind,
        size_bytes           = 0,
        data_offset          = 0,
        link_target          = nil,
        modified_nanoseconds = mtime_ns or shim.TIMESTAMP_UNKNOWN,
        children             = (kind == shim.OBJECT_KIND_DIRECTORY) and {} or nil,
        sorted_names         = nil,
    }
    state.nodes[id] = node
    return node
end

function tar.ensure_directory(state, components, count, mtime_ns)
    local current = state.nodes[state.root_object_id]
    for i = 1, count do
        local name = components[i]
        local child_id = current.children[name]
        if not child_id then
            local dir_node = tar.new_node(state, current.object_id, shim.OBJECT_KIND_DIRECTORY, mtime_ns)
            current.children[name] = dir_node.object_id
            current.sorted_names = nil
            current = dir_node
        else
            local existing = state.nodes[child_id]
            if existing.kind ~= shim.OBJECT_KIND_DIRECTORY then
                return nil
            end
            current = existing
        end
    end
    return current
end

function tar.sorted_children(node)
    if node.sorted_names then
        return node.sorted_names
    end
    local names = {}
    for name in pairs(node.children) do
        names[#names + 1] = name
    end
    table.sort(names)
    node.sorted_names = names
    return names
end

function tar.parse_archive(source, volume_info)
    local total_size = tar.source_size(source)
    local state = {
        source                  = source,
        total_bytes             = total_size,
        root_object_id          = 1,
        next_object_id          = 1,
        nodes                   = {},
        rejected_unsafe_entries = 0,
    }
    tar.new_node(state, 0, shim.OBJECT_KIND_DIRECTORY, shim.TIMESTAMP_UNKNOWN)

    local offset = 0
    local zero_blocks = 0
    local pending_long_name = nil
    local pending_long_link = nil
    local pending_pax = nil

    while (offset + 512) <= total_size do
        local header = tar.read_slice(source, offset, 512)
        if #header < 512 then
            break
        end
        if tar.is_zero_block(header) then
            zero_blocks = zero_blocks + 1
            offset = offset + 512
            if zero_blocks >= 2 then
                break
            end
        else
            zero_blocks = 0
            if not tar.verify_checksum(header) then
                return nil, shim.STATUS_IO_ERROR
            end

            local raw_name = tar.trim_nul(string.sub(header, 1, 100))
            local size_val = tar.parse_octal_or_base256(string.sub(header, 125, 136))
            local mtime_sec = tar.parse_octal_or_base256(string.sub(header, 137, 148))
            local typeflag = string.sub(header, 157, 157)
            local linkname = tar.trim_nul(string.sub(header, 158, 257))
            local magic = string.sub(header, 258, 262)
            local prefix = (magic == "ustar") and tar.trim_nul(string.sub(header, 346, 500)) or ""

            if size_val == nil or size_val < 0 then
                return nil, shim.STATUS_IO_ERROR
            end

            local data_offset = offset + 512
            if (data_offset + size_val) > total_size then
                return nil, shim.STATUS_IO_ERROR
            end
            local padded_size = ((size_val + 511) // 512) * 512
            offset = data_offset + padded_size

            -- Handle GNU LongName / LongLink and PAX extended headers
            if typeflag == "L" then
                pending_long_name = tar.trim_nul(tar.read_slice(source, data_offset, size_val))
            elseif typeflag == "K" then
                pending_long_link = tar.trim_nul(tar.read_slice(source, data_offset, size_val))
            elseif typeflag == "x" then
                pending_pax = tar.parse_pax_records(tar.read_slice(source, data_offset, size_val))
            elseif typeflag == "g" then
                -- Global PAX header ignored for per-entry isolation
            else
                local full_path = raw_name
                if #prefix > 0 then
                    full_path = prefix .. "/" .. raw_name
                end
                if pending_long_name then
                    full_path = pending_long_name
                    pending_long_name = nil
                end
                if pending_long_link then
                    linkname = pending_long_link
                    pending_long_link = nil
                end
                local effective_size = size_val
                local mtime_ns = (mtime_sec and mtime_sec > 0) and (mtime_sec * 1000000000) or shim.TIMESTAMP_UNKNOWN
                if pending_pax then
                    if pending_pax.path then
                        full_path = pending_pax.path
                    end
                    if pending_pax.linkpath then
                        linkname = pending_pax.linkpath
                    end
                    if pending_pax.size then
                        local ps = tonumber(pending_pax.size)
                        if ps and ps >= 0 then
                            effective_size = ps
                        end
                    end
                    pending_pax = nil
                end

                local components, is_root = tar.split_safe_path(full_path, volume_info)
                if not components then
                    state.rejected_unsafe_entries = state.rejected_unsafe_entries + 1
                elseif not is_root then
                    local parent = tar.ensure_directory(state, components, #components - 1, mtime_ns)
                    if parent then
                        local leaf = components[#components]
                        local is_dir = (typeflag == "5") or (string.sub(full_path, -1) == "/")
                        local is_symlink = (typeflag == "2")
                        local is_regular = (typeflag == "0") or (typeflag == "\0")

                        if is_dir then
                            local existing_id = parent.children[leaf]
                            if not existing_id then
                                local node = tar.new_node(state, parent.object_id, shim.OBJECT_KIND_DIRECTORY, mtime_ns)
                                parent.children[leaf] = node.object_id
                                parent.sorted_names = nil
                            else
                                state.nodes[existing_id].modified_nanoseconds = mtime_ns
                            end
                        elseif is_symlink then
                            local node = tar.new_node(state, parent.object_id, shim.OBJECT_KIND_LINK, mtime_ns)
                            node.link_target = linkname
                            node.size_bytes = #linkname
                            parent.children[leaf] = node.object_id
                            parent.sorted_names = nil
                        elseif is_regular then
                            local node = tar.new_node(state, parent.object_id, shim.OBJECT_KIND_FILE, mtime_ns)
                            node.size_bytes = effective_size
                            node.data_offset = data_offset
                            parent.children[leaf] = node.object_id
                            parent.sorted_names = nil
                        end
                    end
                end
            end
        end
    end

    return state, shim.STATUS_OK
end

-- Build the 6-callback + read_symbolic_link tar shim driver via ruby.shim
local tar_shim = shim.define({
    mount = function(context)
        local volume_info = {
            format_name                       = "tar",
            case_policy                       = shim.CASE_SENSITIVE,
            capabilities                      = shim.CAPABILITY_SYMBOLIC_LINKS_READ | shim.CAPABILITY_FOREIGN_POSIX_METADATA,
            max_file_bytes                    = math.maxinteger,
            max_name_bytes                    = math.maxinteger,
            total_bytes                       = tar.source_size(context.source),
            free_bytes                        = 0,
            timestamp_granularity_nanoseconds = 1000000000,
            forbidden_ascii_mask              = { 0, 0 },
            preferred_block_bytes             = 512,
        }
        local state, status = tar.parse_archive(context.source, volume_info)
        if not state then
            return nil, status
        end
        return state, volume_info, state.root_object_id
    end,

    get_object_info = function(state, object_id)
        local node = state.nodes[object_id]
        if not node then
            return nil, shim.STATUS_NOT_FOUND
        end
        local direct_children = 0
        if node.kind == shim.OBJECT_KIND_DIRECTORY then
            direct_children = #tar.sorted_children(node)
        end
        return {
            object_id            = node.object_id,
            parent_object_id     = node.parent_object_id,
            size_bytes           = (node.kind == shim.OBJECT_KIND_DIRECTORY) and 0 or node.size_bytes,
            allocated_bytes      = (node.kind == shim.OBJECT_KIND_FILE) and (((node.size_bytes + 511) // 512) * 512) or 0,
            content_version      = 1,
            modified_nanoseconds = node.modified_nanoseconds,
            created_nanoseconds  = shim.TIMESTAMP_UNKNOWN,
            direct_child_count   = direct_children,
            link_count           = 1,
            attribute_count      = 0,
            kind                 = node.kind,
            flags                = shim.OBJECT_INFO_FLAG_READ_ONLY,
        }
    end,

    list_directory = function(state, directory_id, cursor)
        local node = state.nodes[directory_id]
        if not node then
            return nil, shim.STATUS_NOT_FOUND
        end
        if node.kind ~= shim.OBJECT_KIND_DIRECTORY then
            return nil, shim.STATUS_INVALID
        end
        local names = tar.sorted_children(node)
        local start_index = (cursor and cursor.primary or 0) + 1
        local entries = {}
        for i = start_index, #names do
            local name = names[i]
            local child = state.nodes[node.children[name]]
            entries[#entries + 1] = {
                object_id    = child.object_id,
                entry_cookie = child.object_id,
                name         = name,
                kind         = child.kind,
                flags        = 0,
            }
        end
        return entries, { primary = 0, secondary = 0 }
    end,

    open_child = function(state, directory_id, name)
        local node = state.nodes[directory_id]
        if not node then
            return nil, shim.STATUS_NOT_FOUND
        end
        if node.kind ~= shim.OBJECT_KIND_DIRECTORY then
            return nil, shim.STATUS_INVALID
        end
        local child_id = node.children[name]
        if not child_id then
            return nil, shim.STATUS_NOT_FOUND
        end
        return child_id
    end,

    read_bytes = function(state, object_id, byte_offset, byte_count)
        local node = state.nodes[object_id]
        if not node then
            return nil, shim.STATUS_NOT_FOUND
        end
        if node.kind ~= shim.OBJECT_KIND_FILE then
            return nil, shim.STATUS_INVALID
        end
        if byte_offset >= node.size_bytes then
            return "", true
        end
        local remaining = node.size_bytes - byte_offset
        local to_read = math.min(byte_count, remaining)
        local data = tar.read_slice(state.source, node.data_offset + byte_offset, to_read)
        local eof = (byte_offset + #data) >= node.size_bytes
        return data, eof
    end,

    read_symbolic_link = function(state, object_id)
        local node = state.nodes[object_id]
        if not node then
            return nil, shim.STATUS_NOT_FOUND
        end
        if node.kind ~= shim.OBJECT_KIND_LINK then
            return nil, shim.STATUS_INVALID
        end
        return node.link_target or ""
    end,

    unmount = function(state)
        state.nodes = {}
        return shim.STATUS_OK
    end,
})

return tar_shim
