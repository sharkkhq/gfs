-- user/gfs/shim/shim.lua — Ruby 6-Callback Kahlua (Lua 5.5) Storage Shim SDK (`ruby.shim`)
-- Normative Spec: user/gfs/docs/storage-protocol-v1.md
-- Plain English inside and out. Zero C-isms. Zero arbitrary limits.
-- Freestanding Lua 5.5 / Kahlua compatible (uses only string, table, math, and 64-bit bitwise operators).

local shim = {
    PROTOCOL_VERSION = 1,
    PROTOCOL_MAGIC = "GSTOR001",
    TIMESTAMP_UNKNOWN = math.mininteger,
    INLINE_PAYLOAD_LIMIT = 3840,

    -- Operation codes: Tier 0 — Read-Only Tree
    OPERATION_GET_VOLUME_INFO           = 0x0001,
    OPERATION_OPEN_CHILD                = 0x0002,
    OPERATION_CLOSE_OBJECT              = 0x0003,
    OPERATION_GET_OBJECT_INFO           = 0x0004,
    OPERATION_LIST_DIRECTORY            = 0x0005,
    OPERATION_READ_BYTES                = 0x0006,
    OPERATION_READ_SYMBOLIC_LINK        = 0x0007,
    OPERATION_READ_DIRECTORY_ENTRY_NAME = 0x0008,
    OPERATION_DERIVE_ROOT               = 0x0009,
    OPERATION_REGISTER_SLAB             = 0x000A,
    OPERATION_UNREGISTER_SLAB           = 0x000B,
    OPERATION_MAP_AS_MEMORY             = 0x000C,
    OPERATION_UNMOUNT                   = 0x000D,

    -- Operation codes: Tier 1 — Mutable Tree
    OPERATION_WRITE_BYTES               = 0x0010,
    OPERATION_SET_FILE_SIZE             = 0x0011,
    OPERATION_CREATE_OBJECT             = 0x0012,
    OPERATION_DELETE_CHILD              = 0x0013,
    OPERATION_RENAME_CHILD              = 0x0014,
    OPERATION_SET_OBJECT_INFO           = 0x0015,
    OPERATION_FLUSH                     = 0x0016,

    -- Operation codes: Tier 2 — Transactions, Attributes & High-IOPS Rings
    OPERATION_TRANSACTION_BEGIN         = 0x0020,
    OPERATION_TRANSACTION_COMMIT        = 0x0021,
    OPERATION_TRANSACTION_ABORT         = 0x0022,
    OPERATION_ATTRIBUTE_LIST            = 0x0023,
    OPERATION_ATTRIBUTE_GET             = 0x0024,
    OPERATION_ATTRIBUTE_SET             = 0x0025,
    OPERATION_ATTRIBUTE_DELETE          = 0x0026,
    OPERATION_ATTACH_RINGS              = 0x0027,

    -- Operation codes: Tier 3 — CoW, Snapshots, Verification & Extent Leases
    OPERATION_CLONE_RANGE               = 0x0030,
    OPERATION_SNAPSHOT_CONTROL          = 0x0031,
    OPERATION_VERIFY_INTEGRITY          = 0x0032,
    OPERATION_ACQUIRE_EXTENT_LEASE      = 0x0033,

    -- MessageHeader.flags
    MESSAGE_FLAG_REPLY       = 1 << 0,
    MESSAGE_FLAG_INLINE_DATA = 1 << 1,
    MESSAGE_FLAG_SLAB_DATA   = 1 << 2,
    MESSAGE_FLAG_FORCE_MEDIA = 1 << 3,

    -- VolumeInfo.capabilities
    CAPABILITY_WRITABLE                      = 1 << 0,
    CAPABILITY_ATOMIC_RENAME                 = 1 << 1,
    CAPABILITY_RENAME_EXCHANGE               = 1 << 2,
    CAPABILITY_ATOMIC_TRANSACTION            = 1 << 3,
    CAPABILITY_DURABLE_FLUSH                 = 1 << 4,
    CAPABILITY_SPARSE_FILES                  = 1 << 5,
    CAPABILITY_ATTRIBUTES                    = 1 << 6,
    CAPABILITY_STREAMS                       = 1 << 7,
    CAPABILITY_CLONE_RANGE                   = 1 << 8,
    CAPABILITY_SNAPSHOTS                     = 1 << 9,
    CAPABILITY_DATA_CHECKSUMS                = 1 << 10,
    CAPABILITY_HARD_LINKS                    = 1 << 11,
    CAPABILITY_SYMBOLIC_LINKS_READ           = 1 << 12,
    CAPABILITY_SYMBOLIC_LINKS_CREATE         = 1 << 13,
    CAPABILITY_DIRECT_MEMORY_MAP             = 1 << 14,
    CAPABILITY_SHARED_RINGS                  = 1 << 15,
    CAPABILITY_EXTENT_LEASES                 = 1 << 16,
    CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS = 1 << 17,
    CAPABILITY_SUBTREE_ENCRYPTION            = 1 << 18,
    CAPABILITY_COMPRESSION                   = 1 << 19,
    CAPABILITY_ATOMIC_OBJECT_REPLACE         = 1 << 20,
    CAPABILITY_EVENTUAL_LISTING              = 1 << 21,
    CAPABILITY_FOREIGN_POSIX_METADATA        = 1 << 22,
    CAPABILITY_FOREIGN_DOS_METADATA          = 1 << 23,

    -- Object kinds & flags
    OBJECT_KIND_DIRECTORY = 1,
    OBJECT_KIND_FILE      = 2,
    OBJECT_KIND_LINK      = 3,
    OBJECT_KIND_SPECIAL   = 4,

    OBJECT_INFO_FLAG_READ_ONLY          = 1 << 0,
    OBJECT_INFO_FLAG_HIDDEN             = 1 << 1,
    OBJECT_INFO_FLAG_HAS_ATTRIBUTES     = 1 << 2,
    OBJECT_INFO_FLAG_HAS_STREAMS        = 1 << 3,
    OBJECT_INFO_FLAG_SPARSE             = 1 << 4,
    OBJECT_INFO_FLAG_COMPRESSED         = 1 << 5,
    OBJECT_INFO_FLAG_ENCRYPTED          = 1 << 6,
    OBJECT_INFO_FLAG_HAS_CONTENT_DIGEST = 1 << 7,

    LIST_ENTRY_FLAG_NAME_TRUNCATED = 1 << 0,

    -- Case policies
    CASE_SENSITIVE              = 0,
    CASE_INSENSITIVE_PRESERVING = 1,
    CASE_INSENSITIVE_UPPER      = 2,

    -- Ruby canonical handle rights (matching src/l0_abi/types.asm & shim_sdk.hydro)
    RIGHT_NONE      = 0,
    RIGHT_READ      = 1 << 3,
    RIGHT_WRITE     = 1 << 4,
    RIGHT_MAP       = 1 << 5,
    RIGHT_EXEC      = 1 << 6,
    RIGHT_INSPECT   = 1 << 7,
    RIGHT_CONTROL   = 1 << 8,
    RIGHT_ENUMERATE = 1 << 18,
    RIGHT_FLUSH     = 1 << 19,
    RIGHT_DMA       = 1 << 20,

    -- Canonical status codes (exact 1:1 match with Ruby L0 src/l0_abi/errors.asm)
    STATUS_OK            = 0,
    STATUS_INVALID       = -1,
    STATUS_BAD_HANDLE    = -2,
    STATUS_ACCESS_DENIED = -3,
    STATUS_NO_MEMORY     = -4,
    STATUS_QUOTA         = -5,
    STATUS_TRY_AGAIN     = -6,
    STATUS_TIMED_OUT     = -7,
    STATUS_PEER_CLOSED   = -8,
    STATUS_NOT_FOUND     = -9,
    STATUS_EXISTS        = -10,
    STATUS_BUSY          = -11,
    STATUS_CONFLICT      = -12,
    STATUS_IO_ERROR      = -13,
    STATUS_DEVICE_LOST   = -14,
    STATUS_CANCELED      = -15,
    STATUS_UNSUPPORTED   = -16,
    STATUS_FAULT         = -17,
    STATUS_OUT_OF_RANGE  = -18,
}

shim.DEFAULT_READ_ONLY_RIGHTS = shim.RIGHT_READ | shim.RIGHT_INSPECT | shim.RIGHT_ENUMERATE | shim.RIGHT_FLUSH
shim.DEFAULT_READ_WRITE_RIGHTS = shim.DEFAULT_READ_ONLY_RIGHTS | shim.RIGHT_WRITE

local internal = {}

internal.REQUIRED_RIGHTS = {
    [shim.OPERATION_GET_VOLUME_INFO]           = shim.RIGHT_INSPECT,
    [shim.OPERATION_OPEN_CHILD]                = shim.RIGHT_READ,
    [shim.OPERATION_CLOSE_OBJECT]              = shim.RIGHT_NONE,
    [shim.OPERATION_GET_OBJECT_INFO]           = shim.RIGHT_INSPECT,
    [shim.OPERATION_LIST_DIRECTORY]            = shim.RIGHT_ENUMERATE,
    [shim.OPERATION_READ_BYTES]                = shim.RIGHT_READ,
    [shim.OPERATION_READ_SYMBOLIC_LINK]        = shim.RIGHT_READ,
    [shim.OPERATION_READ_DIRECTORY_ENTRY_NAME] = shim.RIGHT_ENUMERATE,
    [shim.OPERATION_DERIVE_ROOT]               = shim.RIGHT_NONE,
    [shim.OPERATION_REGISTER_SLAB]             = shim.RIGHT_NONE,
    [shim.OPERATION_UNREGISTER_SLAB]           = shim.RIGHT_NONE,
    [shim.OPERATION_MAP_AS_MEMORY]             = shim.RIGHT_READ,
    [shim.OPERATION_UNMOUNT]                   = shim.RIGHT_FLUSH,
    [shim.OPERATION_WRITE_BYTES]               = shim.RIGHT_WRITE,
    [shim.OPERATION_SET_FILE_SIZE]             = shim.RIGHT_WRITE,
    [shim.OPERATION_CREATE_OBJECT]             = shim.RIGHT_WRITE,
    [shim.OPERATION_DELETE_CHILD]              = shim.RIGHT_WRITE,
    [shim.OPERATION_RENAME_CHILD]              = shim.RIGHT_WRITE,
    [shim.OPERATION_SET_OBJECT_INFO]           = shim.RIGHT_WRITE,
    [shim.OPERATION_FLUSH]                     = shim.RIGHT_FLUSH,
    [shim.OPERATION_TRANSACTION_BEGIN]         = shim.RIGHT_WRITE,
    [shim.OPERATION_TRANSACTION_COMMIT]        = shim.RIGHT_WRITE | shim.RIGHT_FLUSH,
    [shim.OPERATION_TRANSACTION_ABORT]         = shim.RIGHT_WRITE,
    [shim.OPERATION_ATTRIBUTE_LIST]            = shim.RIGHT_INSPECT,
    [shim.OPERATION_ATTRIBUTE_GET]             = shim.RIGHT_INSPECT,
    [shim.OPERATION_ATTRIBUTE_SET]             = shim.RIGHT_WRITE,
    [shim.OPERATION_ATTRIBUTE_DELETE]          = shim.RIGHT_WRITE,
    [shim.OPERATION_ATTACH_RINGS]              = shim.RIGHT_READ,
    [shim.OPERATION_CLONE_RANGE]               = shim.RIGHT_READ | shim.RIGHT_WRITE,
    [shim.OPERATION_SNAPSHOT_CONTROL]          = shim.RIGHT_WRITE | shim.RIGHT_FLUSH,
    [shim.OPERATION_VERIFY_INTEGRITY]          = shim.RIGHT_READ | shim.RIGHT_INSPECT,
    [shim.OPERATION_ACQUIRE_EXTENT_LEASE]      = shim.RIGHT_READ,
}

internal.REQUIRED_CAPABILITY = {
    [shim.OPERATION_GET_VOLUME_INFO]           = 0,
    [shim.OPERATION_OPEN_CHILD]                = 0,
    [shim.OPERATION_CLOSE_OBJECT]              = 0,
    [shim.OPERATION_GET_OBJECT_INFO]           = 0,
    [shim.OPERATION_LIST_DIRECTORY]            = 0,
    [shim.OPERATION_READ_BYTES]                = 0,
    [shim.OPERATION_READ_DIRECTORY_ENTRY_NAME] = 0,
    [shim.OPERATION_DERIVE_ROOT]               = 0,
    [shim.OPERATION_REGISTER_SLAB]             = 0,
    [shim.OPERATION_UNREGISTER_SLAB]           = 0,
    [shim.OPERATION_UNMOUNT]                   = 0,
    [shim.OPERATION_READ_SYMBOLIC_LINK]        = shim.CAPABILITY_SYMBOLIC_LINKS_READ,
    [shim.OPERATION_MAP_AS_MEMORY]             = shim.CAPABILITY_DIRECT_MEMORY_MAP,
    [shim.OPERATION_WRITE_BYTES]               = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_SET_FILE_SIZE]             = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_CREATE_OBJECT]             = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_DELETE_CHILD]              = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_RENAME_CHILD]              = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_SET_OBJECT_INFO]           = shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_FLUSH]                     = shim.CAPABILITY_DURABLE_FLUSH,
    [shim.OPERATION_TRANSACTION_BEGIN]         = shim.CAPABILITY_ATOMIC_TRANSACTION,
    [shim.OPERATION_TRANSACTION_COMMIT]        = shim.CAPABILITY_ATOMIC_TRANSACTION,
    [shim.OPERATION_TRANSACTION_ABORT]         = shim.CAPABILITY_ATOMIC_TRANSACTION,
    [shim.OPERATION_ATTRIBUTE_LIST]            = shim.CAPABILITY_ATTRIBUTES,
    [shim.OPERATION_ATTRIBUTE_GET]             = shim.CAPABILITY_ATTRIBUTES,
    [shim.OPERATION_ATTRIBUTE_SET]             = shim.CAPABILITY_ATTRIBUTES | shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_ATTRIBUTE_DELETE]          = shim.CAPABILITY_ATTRIBUTES | shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_ATTACH_RINGS]              = shim.CAPABILITY_SHARED_RINGS,
    [shim.OPERATION_CLONE_RANGE]               = shim.CAPABILITY_CLONE_RANGE | shim.CAPABILITY_WRITABLE,
    [shim.OPERATION_SNAPSHOT_CONTROL]          = shim.CAPABILITY_SNAPSHOTS,
    [shim.OPERATION_VERIFY_INTEGRITY]          = shim.CAPABILITY_DATA_CHECKSUMS,
    [shim.OPERATION_ACQUIRE_EXTENT_LEASE]      = shim.CAPABILITY_EXTENT_LEASES,
}

internal.MANDATORY_CALLBACKS = {
    "mount",
    "get_object_info",
    "list_directory",
    "open_child",
    "read_bytes",
    "unmount",
}

function shim.operation_required_rights(operation)
    local rights = internal.REQUIRED_RIGHTS[operation]
    if rights == nil then
        return 0xFFFFFFFF
    end
    return rights
end

function shim.operation_required_capability(operation)
    local cap = internal.REQUIRED_CAPABILITY[operation]
    if cap == nil then
        return ~0
    end
    return cap
end

function shim.attenuate_rights(rights_ceiling, requested_rights)
    return (rights_ceiling or 0) & (requested_rights or 0)
end

function shim.ascii_char_forbidden(volume_info, ascii_byte)
    if ascii_byte >= 128 or not volume_info or not volume_info.forbidden_ascii_mask then
        return false
    end
    local mask = volume_info.forbidden_ascii_mask
    if ascii_byte < 64 then
        local low = mask[1] or 0
        return (low & (1 << ascii_byte)) ~= 0
    else
        local high = mask[2] or 0
        return (high & (1 << (ascii_byte - 64))) ~= 0
    end
end

-- Enforce strict component-name confinement and volume policy.
function shim.validate_component_name(name, volume_info)
    if type(name) ~= "string" then
        return shim.STATUS_INVALID
    end
    local byte_count = #name
    if byte_count == 0 then
        return shim.STATUS_INVALID
    end
    if volume_info and volume_info.max_name_bytes and volume_info.max_name_bytes > 0 then
        if byte_count > volume_info.max_name_bytes then
            return shim.STATUS_OUT_OF_RANGE
        end
    end
    if name == "." or name == ".." then
        return shim.STATUS_INVALID
    end
    for i = 1, byte_count do
        local byte_value = string.byte(name, i)
        if byte_value == 0 or byte_value == 0x2F then
            return shim.STATUS_INVALID
        end
        if shim.ascii_char_forbidden(volume_info, byte_value) then
            return shim.STATUS_INVALID
        end
    end
    return shim.STATUS_OK
end

-- Build a 128-bit forbidden_ascii_mask table { low64, high64 } from a string of disallowed ASCII characters.
function shim.build_forbidden_ascii_mask(disallowed_chars)
    local low = 0
    local high = 0
    if type(disallowed_chars) == "string" then
        for i = 1, #disallowed_chars do
            local b = string.byte(disallowed_chars, i)
            if b < 64 then
                low = low | (1 << b)
            elseif b < 128 then
                high = high | (1 << (b - 64))
            end
        end
    end
    return { low, high }
end

function internal.sanitize_capabilities(callbacks, declared_caps, rights_ceiling)
    local caps = declared_caps or 0
    local has_mutators = type(callbacks.write_bytes) == "function"
        or type(callbacks.set_file_size) == "function"
        or type(callbacks.create_object) == "function"
        or type(callbacks.delete_child) == "function"
        or type(callbacks.rename_child) == "function"

    if (not has_mutators) or ((rights_ceiling & shim.RIGHT_WRITE) == 0) then
        caps = caps & ~(shim.CAPABILITY_WRITABLE | shim.CAPABILITY_ATOMIC_RENAME | shim.CAPABILITY_RENAME_EXCHANGE)
    end
    if type(callbacks.flush) ~= "function" then
        caps = caps & ~shim.CAPABILITY_DURABLE_FLUSH
    end
    if type(callbacks.read_symbolic_link) ~= "function" then
        caps = caps & ~shim.CAPABILITY_SYMBOLIC_LINKS_READ
    end
    if type(callbacks.map_as_memory) ~= "function" then
        caps = caps & ~shim.CAPABILITY_DIRECT_MEMORY_MAP
    end
    if type(callbacks.transaction_begin) ~= "function" then
        caps = caps & ~shim.CAPABILITY_ATOMIC_TRANSACTION
    end
    if type(callbacks.attribute_get) ~= "function" then
        caps = caps & ~shim.CAPABILITY_ATTRIBUTES
    end
    if type(callbacks.clone_range) ~= "function" then
        caps = caps & ~shim.CAPABILITY_CLONE_RANGE
    end
    if type(callbacks.snapshot_control) ~= "function" then
        caps = caps & ~shim.CAPABILITY_SNAPSHOTS
    end
    if type(callbacks.verify_integrity) ~= "function" then
        caps = caps & ~shim.CAPABILITY_DATA_CHECKSUMS
    end
    if type(callbacks.acquire_extent_lease) ~= "function" then
        caps = caps & ~shim.CAPABILITY_EXTENT_LEASES
    end
    if type(callbacks.attach_rings) ~= "function" then
        caps = caps & ~shim.CAPABILITY_SHARED_RINGS
    end
    return caps
end

function internal.compute_profile_tier(callbacks, caps)
    if (caps & shim.CAPABILITY_WRITABLE) == 0 then
        return 0
    end
    local tier1_ready = type(callbacks.write_bytes) == "function"
        and type(callbacks.set_file_size) == "function"
        and type(callbacks.create_object) == "function"
        and type(callbacks.delete_child) == "function"
        and type(callbacks.rename_child) == "function"
        and type(callbacks.flush) == "function"
    if not tier1_ready then
        return 0
    end
    if (caps & (shim.CAPABILITY_CLONE_RANGE | shim.CAPABILITY_SNAPSHOTS | shim.CAPABILITY_DATA_CHECKSUMS)) ~= 0 then
        return 3
    end
    if (caps & (shim.CAPABILITY_ATOMIC_TRANSACTION | shim.CAPABILITY_ATTRIBUTES | shim.CAPABILITY_DIRECT_MEMORY_MAP | shim.CAPABILITY_SHARED_RINGS)) ~= 0 then
        return 2
    end
    return 1
end

function internal.make_reply(request, status, payload, auxiliary)
    return {
        magic          = shim.PROTOCOL_MAGIC,
        request_id     = request.request_id or 0,
        object_id      = request.object_id or 0,
        transaction_id = request.transaction_id or 0,
        operation      = request.operation or 0,
        flags          = shim.MESSAGE_FLAG_REPLY | (payload ~= nil and shim.MESSAGE_FLAG_INLINE_DATA or 0),
        status         = status,
        payload        = payload,
        auxiliary      = auxiliary or 0,
    }
end

function internal.truncate_utf8_prefix(text, max_bytes)
    if max_bytes <= 0 then
        return ""
    end
    if #text <= max_bytes then
        return text
    end
    local cut = max_bytes
    while cut > 0 and (string.byte(text, cut + 1) & 0xC0) == 0x80 do
        cut = cut - 1
    end
    return string.sub(text, 1, cut)
end

local Session = {}
Session.__index = Session

function internal.new_session(callbacks, driver_state, base_volume_info, root_object_id, rights_ceiling, shared_lifecycle)
    local honest_caps = internal.sanitize_capabilities(callbacks, base_volume_info.capabilities, rights_ceiling)
    local volume_info = {
        protocol_version                  = shim.PROTOCOL_VERSION,
        profile_tier                      = internal.compute_profile_tier(callbacks, honest_caps),
        case_policy                       = base_volume_info.case_policy or shim.CASE_SENSITIVE,
        capabilities                      = honest_caps,
        max_file_bytes                    = base_volume_info.max_file_bytes or math.maxinteger,
        max_name_bytes                    = base_volume_info.max_name_bytes or math.maxinteger,
        total_bytes                       = base_volume_info.total_bytes or 0,
        free_bytes                        = base_volume_info.free_bytes or 0,
        timestamp_granularity_nanoseconds = base_volume_info.timestamp_granularity_nanoseconds or 1,
        forbidden_ascii_mask              = base_volume_info.forbidden_ascii_mask or { 0, 0 },
        volume_identifier                 = base_volume_info.volume_identifier or string.rep("\0", 16),
        preferred_block_bytes             = base_volume_info.preferred_block_bytes or 4096,
        active_rights                     = rights_ceiling,
        format_name                       = base_volume_info.format_name or "unknown",
        format_name_bytes                 = #(base_volume_info.format_name or "unknown"),
        unicode_normalization             = base_volume_info.unicode_normalization or 0,
    }

    local session = {
        callbacks       = callbacks,
        driver_state    = driver_state,
        volume_info     = volume_info,
        root_object_id  = root_object_id,
        rights_ceiling  = rights_ceiling,
        open_objects    = { [root_object_id] = rights_ceiling },
        entry_name_cache = {},
        slabs           = {},
        next_slab_id    = 1,
        lifecycle       = shared_lifecycle or { unmounted = false },
    }
    return setmetatable(session, Session)
end

function Session:resolve_object(object_id)
    if object_id == nil or object_id == 0 then
        return self.root_object_id, self.open_objects[self.root_object_id]
    end
    local granted = self.open_objects[object_id]
    if granted == nil then
        return nil, nil
    end
    return object_id, granted
end

function Session:derive_root(object_id, rights_mask)
    if self.lifecycle.unmounted then
        return nil, shim.STATUS_IO_ERROR
    end
    local target_id, target_rights = self:resolve_object(object_id)
    if not target_id then
        return nil, shim.STATUS_NOT_FOUND
    end
    local attenuated = shim.attenuate_rights(target_rights, rights_mask)
    local child = internal.new_session(
        self.callbacks,
        self.driver_state,
        self.volume_info,
        target_id,
        attenuated,
        self.lifecycle
    )
    return child, shim.STATUS_OK
end

function Session:resolve_name_span(span)
    if type(span) == "string" then
        return span, shim.STATUS_OK
    end
    if type(span) ~= "table" then
        return nil, shim.STATUS_INVALID
    end
    if span.slab_id and span.slab_id ~= 0 then
        local slab = self.slabs[span.slab_id]
        if not slab then
            return nil, shim.STATUS_NOT_FOUND
        end
        local offset = span.slab_offset or 0
        local count = span.byte_count or 0
        if offset < 0 or count < 0 or (offset + count) > #slab.data then
            return nil, shim.STATUS_OUT_OF_RANGE
        end
        return string.sub(slab.data, offset + 1, offset + count), shim.STATUS_OK
    end
    if type(span.inline_name) == "string" then
        return span.inline_name, shim.STATUS_OK
    end
    return nil, shim.STATUS_INVALID
end

function Session:dispatch(request)
    if type(request) ~= "table" then
        return internal.make_reply({}, shim.STATUS_INVALID, nil, 0)
    end
    if request.magic ~= nil and request.magic ~= shim.PROTOCOL_MAGIC then
        return internal.make_reply(request, shim.STATUS_INVALID, nil, 0)
    end
    if ((request.flags or 0) & shim.MESSAGE_FLAG_REPLY) ~= 0 then
        return internal.make_reply(request, shim.STATUS_INVALID, nil, 0)
    end
    if self.lifecycle.unmounted then
        return internal.make_reply(request, shim.STATUS_IO_ERROR, nil, 0)
    end

    local op = request.operation
    local req_cap = shim.operation_required_capability(op)
    if req_cap == ~0 or (self.volume_info.capabilities & req_cap) ~= req_cap then
        return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
    end

    local req_rights = shim.operation_required_rights(op)
    if req_rights == 0xFFFFFFFF then
        return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
    end
    if (self.rights_ceiling & req_rights) ~= req_rights then
        return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
    end

    -- Tier 0 operations
    if op == shim.OPERATION_GET_VOLUME_INFO then
        return internal.make_reply(request, shim.STATUS_OK, self.volume_info, 0)

    elseif op == shim.OPERATION_GET_OBJECT_INFO then
        local target_id, target_rights = self:resolve_object(request.object_id)
        if not target_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (target_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local info, err = self.callbacks.get_object_info(self.driver_state, target_id)
        if not info then
            return internal.make_reply(request, err or shim.STATUS_NOT_FOUND, nil, 0)
        end
        -- Confine parent_object_id at the derived root boundary and clamp effective_rights
        local normalized = {
            object_id              = info.object_id or target_id,
            parent_object_id       = (target_id == self.root_object_id) and 0 or (info.parent_object_id or 0),
            size_bytes             = info.size_bytes or 0,
            allocated_bytes        = info.allocated_bytes or (info.size_bytes or 0),
            content_version        = info.content_version or 1,
            modified_nanoseconds   = info.modified_nanoseconds or shim.TIMESTAMP_UNKNOWN,
            created_nanoseconds    = info.created_nanoseconds or shim.TIMESTAMP_UNKNOWN,
            direct_child_count     = info.direct_child_count or 0,
            descendant_files       = info.descendant_files or 0,
            descendant_directories = info.descendant_directories or 0,
            subtree_logical_bytes  = info.subtree_logical_bytes or 0,
            subtree_physical_bytes = info.subtree_physical_bytes or 0,
            subtree_quota_bytes    = info.subtree_quota_bytes or 0,
            link_count             = info.link_count or 1,
            attribute_count        = info.attribute_count or 0,
            kind                   = info.kind or shim.OBJECT_KIND_FILE,
            flags                  = info.flags or 0,
            effective_rights       = shim.attenuate_rights(target_rights, info.effective_rights or target_rights),
            content_digest         = info.content_digest,
        }
        return internal.make_reply(request, shim.STATUS_OK, normalized, 0)

    elseif op == shim.OPERATION_OPEN_CHILD then
        local dir_id, dir_rights = self:resolve_object(request.object_id)
        if not dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (dir_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local name, span_status = self:resolve_name_span(request.name)
        if span_status ~= shim.STATUS_OK then
            return internal.make_reply(request, span_status, nil, 0)
        end
        local name_status = shim.validate_component_name(name, self.volume_info)
        if name_status ~= shim.STATUS_OK then
            return internal.make_reply(request, name_status, nil, 0)
        end
        local requested = request.requested_rights or dir_rights
        local child_rights = shim.attenuate_rights(dir_rights, requested)
        local child_id, err = self.callbacks.open_child(self.driver_state, dir_id, name, child_rights)
        if not child_id then
            return internal.make_reply(request, err or shim.STATUS_NOT_FOUND, nil, 0)
        end
        local existing = self.open_objects[child_id]
        if existing then
            self.open_objects[child_id] = existing | child_rights
        else
            self.open_objects[child_id] = child_rights
        end
        return internal.make_reply(request, shim.STATUS_OK, { object_id = child_id, effective_rights = child_rights }, 0)

    elseif op == shim.OPERATION_CLOSE_OBJECT then
        local target_id = request.object_id
        if target_id == nil or target_id == 0 or target_id == self.root_object_id then
            return internal.make_reply(request, shim.STATUS_OK, nil, 0)
        end
        if self.open_objects[target_id] == nil then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        self.open_objects[target_id] = nil
        return internal.make_reply(request, shim.STATUS_OK, nil, 0)

    elseif op == shim.OPERATION_LIST_DIRECTORY then
        local dir_id, dir_rights = self:resolve_object(request.object_id)
        if not dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (dir_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local cursor = request.cursor or { primary = 0, secondary = 0 }
        local raw_entries, next_cursor = self.callbacks.list_directory(self.driver_state, dir_id, cursor)
        if not raw_entries then
            return internal.make_reply(request, next_cursor or shim.STATUS_NOT_FOUND, nil, 0)
        end
        local max_inline = request.max_inline_name_bytes
        local packed = {}
        local dir_cache = self.entry_name_cache[dir_id]
        if not dir_cache then
            dir_cache = {}
            self.entry_name_cache[dir_id] = dir_cache
        end
        for i = 1, #raw_entries do
            local item = raw_entries[i]
            local full_name = item.name or ""
            local cookie = item.entry_cookie or item.object_id or i
            dir_cache[cookie] = full_name
            local inline_name = full_name
            local flags = item.flags or 0
            if max_inline ~= nil and #full_name > max_inline then
                inline_name = internal.truncate_utf8_prefix(full_name, max_inline)
                flags = flags | shim.LIST_ENTRY_FLAG_NAME_TRUNCATED
            end
            packed[i] = {
                object_id         = item.object_id,
                entry_cookie      = cookie,
                name_bytes        = #full_name,
                inline_name_bytes = #inline_name,
                name              = inline_name,
                kind              = item.kind,
                flags             = flags,
            }
        end
        return internal.make_reply(request, shim.STATUS_OK, {
            entries = packed,
            next_cursor = next_cursor or { primary = 0, secondary = 0 },
        }, #packed)

    elseif op == shim.OPERATION_READ_DIRECTORY_ENTRY_NAME then
        local dir_id, dir_rights = self:resolve_object(request.object_id)
        if not dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (dir_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local cookie = request.entry_cookie
        local byte_offset = request.byte_offset or 0
        local byte_count = request.byte_count or math.maxinteger
        if byte_offset < 0 or byte_count < 0 then
            return internal.make_reply(request, shim.STATUS_INVALID, nil, 0)
        end
        local full_name = nil
        if type(self.callbacks.read_directory_entry_name) == "function" then
            local slice, err = self.callbacks.read_directory_entry_name(self.driver_state, dir_id, cookie, byte_offset, byte_count)
            if not slice then
                return internal.make_reply(request, err or shim.STATUS_NOT_FOUND, nil, 0)
            end
            return internal.make_reply(request, shim.STATUS_OK, { name = slice }, #slice)
        end
        local dir_cache = self.entry_name_cache[dir_id]
        if dir_cache then
            full_name = dir_cache[cookie]
        end
        if not full_name then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if byte_offset >= #full_name then
            return internal.make_reply(request, shim.STATUS_OK, { name = "" }, 0)
        end
        local stop_pos = math.min(#full_name, byte_offset + byte_count)
        local slice = string.sub(full_name, byte_offset + 1, stop_pos)
        return internal.make_reply(request, shim.STATUS_OK, { name = slice }, #slice)

    elseif op == shim.OPERATION_READ_BYTES then
        local file_id, file_rights = self:resolve_object(request.object_id)
        if not file_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (file_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local offset = request.file_offset or 0
        local count = request.byte_count or 0
        if offset < 0 or count < 0 then
            return internal.make_reply(request, shim.STATUS_INVALID, nil, 0)
        end
        local data, eof_or_err = self.callbacks.read_bytes(self.driver_state, file_id, offset, count)
        if data == nil then
            return internal.make_reply(request, eof_or_err or shim.STATUS_IO_ERROR, nil, 0)
        end
        -- Optional slab write-through when slab_id != 0
        if request.slab_id and request.slab_id ~= 0 then
            local slab = self.slabs[request.slab_id]
            if not slab then
                return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
            end
            local slab_off = request.slab_offset or 0
            if slab_off < 0 or (slab_off + #data) > slab.capacity then
                return internal.make_reply(request, shim.STATUS_OUT_OF_RANGE, nil, 0)
            end
            local prefix = string.sub(slab.data, 1, slab_off)
            local suffix = string.sub(slab.data, slab_off + #data + 1)
            slab.data = prefix .. data .. suffix
        end
        return internal.make_reply(request, shim.STATUS_OK, {
            data = data,
            bytes_transferred = #data,
            end_of_file = (eof_or_err == true),
        }, #data)

    elseif op == shim.OPERATION_READ_SYMBOLIC_LINK then
        local link_id, link_rights = self:resolve_object(request.object_id)
        if not link_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (link_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local target, err = self.callbacks.read_symbolic_link(self.driver_state, link_id)
        if not target then
            return internal.make_reply(request, err or shim.STATUS_INVALID, nil, 0)
        end
        return internal.make_reply(request, shim.STATUS_OK, { target = target }, #target)

    elseif op == shim.OPERATION_DERIVE_ROOT then
        local child_session, status = self:derive_root(request.object_id, request.rights_mask or request.auxiliary or 0)
        if status ~= shim.STATUS_OK then
            return internal.make_reply(request, status, nil, 0)
        end
        return internal.make_reply(request, shim.STATUS_OK, {
            session = child_session,
            active_rights = child_session.rights_ceiling,
        }, child_session.rights_ceiling)

    elseif op == shim.OPERATION_REGISTER_SLAB then
        local capacity = request.capacity or #(request.initial_data or "")
        if capacity <= 0 then
            return internal.make_reply(request, shim.STATUS_INVALID, nil, 0)
        end
        local data = request.initial_data or string.rep("\0", capacity)
        if #data < capacity then
            data = data .. string.rep("\0", capacity - #data)
        end
        local slab_id = self.next_slab_id
        self.next_slab_id = slab_id + 1
        self.slabs[slab_id] = { capacity = capacity, data = data }
        return internal.make_reply(request, shim.STATUS_OK, { slab_id = slab_id }, slab_id)

    elseif op == shim.OPERATION_UNREGISTER_SLAB then
        local slab_id = request.slab_id or request.auxiliary
        if not slab_id or not self.slabs[slab_id] then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        self.slabs[slab_id] = nil
        return internal.make_reply(request, shim.STATUS_OK, nil, 0)

    elseif op == shim.OPERATION_MAP_AS_MEMORY then
        local file_id, file_rights = self:resolve_object(request.object_id)
        if not file_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (file_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local vmo, err = self.callbacks.map_as_memory(self.driver_state, file_id, shim.attenuate_rights(file_rights, request.rights_mask or file_rights))
        if not vmo then
            return internal.make_reply(request, err or shim.STATUS_UNSUPPORTED, nil, 0)
        end
        return internal.make_reply(request, shim.STATUS_OK, { vmo = vmo }, 0)

    elseif op == shim.OPERATION_UNMOUNT then
        local status = self.callbacks.unmount(self.driver_state)
        if status == nil then
            status = shim.STATUS_OK
        end
        if status == shim.STATUS_OK then
            self.lifecycle.unmounted = true
        end
        return internal.make_reply(request, status, nil, 0)

    -- Tier 1 optional mutators
    elseif op == shim.OPERATION_WRITE_BYTES then
        if type(self.callbacks.write_bytes) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local file_id, file_rights = self:resolve_object(request.object_id)
        if not file_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (file_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local written, updated_size, version = self.callbacks.write_bytes(
            self.driver_state, file_id, request.file_offset or 0, request.data or "", request.transaction_id or 0
        )
        if written == nil then
            return internal.make_reply(request, updated_size or shim.STATUS_IO_ERROR, nil, 0)
        end
        return internal.make_reply(request, shim.STATUS_OK, {
            bytes_transferred = written,
            updated_size = updated_size or 0,
            content_version = version or 1,
        }, written)

    elseif op == shim.OPERATION_SET_FILE_SIZE then
        if type(self.callbacks.set_file_size) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local file_id, file_rights = self:resolve_object(request.object_id)
        if not file_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (file_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local updated_size, version = self.callbacks.set_file_size(
            self.driver_state, file_id, request.size_bytes or 0, request.transaction_id or 0
        )
        if updated_size == nil then
            return internal.make_reply(request, version or shim.STATUS_IO_ERROR, nil, 0)
        end
        return internal.make_reply(request, shim.STATUS_OK, {
            updated_size = updated_size,
            content_version = version or 1,
        }, 0)

    elseif op == shim.OPERATION_CREATE_OBJECT then
        if type(self.callbacks.create_object) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local dir_id, dir_rights = self:resolve_object(request.object_id)
        if not dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (dir_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local name, span_status = self:resolve_name_span(request.name)
        if span_status ~= shim.STATUS_OK then
            return internal.make_reply(request, span_status, nil, 0)
        end
        local name_status = shim.validate_component_name(name, self.volume_info)
        if name_status ~= shim.STATUS_OK then
            return internal.make_reply(request, name_status, nil, 0)
        end
        local child_id, err = self.callbacks.create_object(
            self.driver_state, dir_id, name, request.kind or shim.OBJECT_KIND_FILE,
            request.create_flags or 0, request.transaction_id or 0
        )
        if not child_id then
            return internal.make_reply(request, err or shim.STATUS_IO_ERROR, nil, 0)
        end
        local child_rights = shim.attenuate_rights(dir_rights, request.requested_rights or dir_rights)
        self.open_objects[child_id] = child_rights
        return internal.make_reply(request, shim.STATUS_OK, { object_id = child_id, effective_rights = child_rights }, 0)

    elseif op == shim.OPERATION_DELETE_CHILD then
        if type(self.callbacks.delete_child) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local dir_id, dir_rights = self:resolve_object(request.object_id)
        if not dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (dir_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local name, span_status = self:resolve_name_span(request.name)
        if span_status ~= shim.STATUS_OK then
            return internal.make_reply(request, span_status, nil, 0)
        end
        local name_status = shim.validate_component_name(name, self.volume_info)
        if name_status ~= shim.STATUS_OK then
            return internal.make_reply(request, name_status, nil, 0)
        end
        local status = self.callbacks.delete_child(self.driver_state, dir_id, name, request.transaction_id or 0)
        return internal.make_reply(request, status or shim.STATUS_OK, nil, 0)

    elseif op == shim.OPERATION_RENAME_CHILD then
        if type(self.callbacks.rename_child) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local src_dir_id, src_rights = self:resolve_object(request.object_id)
        local dst_dir_id, dst_rights = self:resolve_object(request.destination_directory_id)
        if not src_dir_id or not dst_dir_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (src_rights & req_rights) ~= req_rights or (dst_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local src_name, s1 = self:resolve_name_span(request.source_name)
        local dst_name, s2 = self:resolve_name_span(request.destination_name)
        if s1 ~= shim.STATUS_OK then return internal.make_reply(request, s1, nil, 0) end
        if s2 ~= shim.STATUS_OK then return internal.make_reply(request, s2, nil, 0) end
        local v1 = shim.validate_component_name(src_name, self.volume_info)
        if v1 ~= shim.STATUS_OK then return internal.make_reply(request, v1, nil, 0) end
        local v2 = shim.validate_component_name(dst_name, self.volume_info)
        if v2 ~= shim.STATUS_OK then return internal.make_reply(request, v2, nil, 0) end
        local status = self.callbacks.rename_child(
            self.driver_state, src_dir_id, src_name, dst_dir_id, dst_name,
            request.rename_flags or 0, request.transaction_id or 0
        )
        return internal.make_reply(request, status or shim.STATUS_OK, nil, 0)

    elseif op == shim.OPERATION_SET_OBJECT_INFO then
        if type(self.callbacks.set_object_info) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local target_id, target_rights = self:resolve_object(request.object_id)
        if not target_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (target_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local status = self.callbacks.set_object_info(self.driver_state, target_id, request.updates or {}, request.transaction_id or 0)
        return internal.make_reply(request, status or shim.STATUS_OK, nil, 0)

    elseif op == shim.OPERATION_FLUSH then
        if type(self.callbacks.flush) ~= "function" then
            return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
        end
        local target_id, target_rights = self:resolve_object(request.object_id)
        if not target_id then
            return internal.make_reply(request, shim.STATUS_NOT_FOUND, nil, 0)
        end
        if (target_rights & req_rights) ~= req_rights then
            return internal.make_reply(request, shim.STATUS_ACCESS_DENIED, nil, 0)
        end
        local force_media = ((request.flags or 0) & shim.MESSAGE_FLAG_FORCE_MEDIA) ~= 0
        local status = self.callbacks.flush(self.driver_state, target_id, force_media)
        return internal.make_reply(request, status or shim.STATUS_OK, nil, 0)
    end

    return internal.make_reply(request, shim.STATUS_UNSUPPORTED, nil, 0)
end

-- Drive a Ruby ChannelEnd / Port message loop over an explicit transport adapter.
function Session:serve_channel(transport)
    if type(transport) ~= "table" or type(transport.receive) ~= "function" or type(transport.send) ~= "function" then
        return shim.STATUS_INVALID
    end
    while not self.lifecycle.unmounted do
        local request = transport.receive()
        if request == nil then
            break
        end
        local reply = self:dispatch(request)
        transport.send(reply)
    end
    return shim.STATUS_OK
end

-- Define a validated 6-callback filesystem shim driver.
function shim.define(callbacks)
    if type(callbacks) ~= "table" then
        error("ruby.shim.define expects a callback table")
    end
    for i = 1, #internal.MANDATORY_CALLBACKS do
        local name = internal.MANDATORY_CALLBACKS[i]
        if type(callbacks[name]) ~= "function" then
            error("ruby.shim.define missing mandatory Tier-0 callback: " .. name)
        end
    end

    local definition = { callbacks = callbacks }

    function definition:mount(source, options)
        local opts = options or {}
        local default_rights = (type(callbacks.write_bytes) == "function")
            and shim.DEFAULT_READ_WRITE_RIGHTS
            or shim.DEFAULT_READ_ONLY_RIGHTS
        local rights_ceiling = opts.rights_ceiling or default_rights

        local state, volume_info, root_object_id = callbacks.mount({
            source = source,
            options = opts,
            rights_ceiling = rights_ceiling,
        })
        if not state then
            return nil, volume_info or shim.STATUS_IO_ERROR
        end
        if type(volume_info) ~= "table" then
            return nil, shim.STATUS_INVALID
        end
        return internal.new_session(
            callbacks,
            state,
            volume_info,
            root_object_id or 1,
            rights_ceiling,
            { unmounted = false }
        ), shim.STATUS_OK
    end

    return definition
end

return shim
