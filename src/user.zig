const std = @import("std");

pub fn getUid(username: [:0]const u8) ?std.posix.uid_t {
    var buf: [1024]u8 = undefined; // buffer for getpwnam_r
    var pwd: std.c.passwd = undefined;
    var result: ?*std.c.passwd = null;

    // username.ptr is already [*:0]const u8; &username[0] is *const u8 and
    // will not coerce to a sentinel pointer.
    const ret = std.c.getpwnam_r(username.ptr, &pwd, &buf, buf.len, &result);

    if (ret != 0 or result == null) {
        return null;
    }

    return pwd.uid;
}

/// Validate that a username contains only safe characters.
/// Prevents path traversal attacks when the username is used in file paths.
/// Valid: a-z, A-Z, 0-9, underscore, hyphen. Must not be empty, must not start with '-' or '@'.
pub fn isValidUsername(name: []const u8) bool {
    if (name.len == 0) return false;
    if (name.len > 32) return false;
    if (name[0] == '-' or name[0] == '@') return false;
    for (name) |ch| {
        switch (ch) {
            'a'...'z', 'A'...'Z', '0'...'9', '_', '-' => {},
            else => return false,
        }
    }
    return true;
}

pub fn getUsername(allocator: std.mem.Allocator, uid: std.posix.uid_t) !?[:0]const u8 {
    var buf: [1024]u8 = undefined;
    var pwd: std.c.passwd = undefined;
    var result: ?*std.c.passwd = null;

    const ret = std.c.getpwuid_r(uid, &pwd, &buf, buf.len, &result);
    if (ret != 0 or result == null) return null;

    // std.c.passwd fields are optional pointers, unlike translate-c's [*c].
    const name = pwd.name orelse return null;
    return try allocator.dupeSentinel(u8, std.mem.sliceTo(name, 0), 0);
}

test {
    _ = @import("user_test.zig");
}
