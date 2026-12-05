using ServerShared.Titles;
using System.Text;

namespace Plugin.RockstarServer.Ros.Services;

/// <summary>
/// ROS cloud storage: every path with a "cloudservices" segment, such as
/// /cloud/11/cloudservices/members/np/&lt;id&gt;/GTA5/saves/mpstats. GTA V
/// builds these (PS3 1.27 0xd44f28) from a namespace, "members", "crews",
/// the title's own space or "global", and a file path, on the same ROS host
/// as its web services, with the session's ticket in the Scs-Ticket header.
///
/// Files live under &lt;DataDir&gt;/cloud/&lt;title&gt;/&lt;path after cloudservices/&gt;.
///   GET/HEAD   the file, 404 when there is none, 304 for If-Modified-Since
///   POST/PUT   stores the body (the "fileField" part of a multipart body,
///              as the client sends it, or the whole body); ?append=1 appends
///   DELETE     removes it
/// What the client expects back from a write is not confirmed yet: an empty
/// 200 unless a response file
/// Titles/&lt;Title&gt;/ros/cloudservices/&lt;namespace&gt;/&lt;HTTP method&gt;.xml exists
/// ("…/cloudservices/members/POST.xml").
/// </summary>
internal static class CloudStorage
{
    public const string Segment = "cloudservices";

    public static bool Handle(ServerSender s, TitleDescriptor? title, string[] segments)
    {
        int at = Array.FindIndex(segments, x => x.Equals(Segment, StringComparison.OrdinalIgnoreCase));
        var relative = string.Join('/', segments[(at + 1)..]);
        var method = s.Request.Method.ToUpperInvariant();
        var call = RosCall.ForPath(s, title, Segment, segments.Length > at + 1 ? segments[at + 1] : "", method);
        call.Capture();

        if (title is null)
        {
            call.Respond(RosPlugin.Settings.MissingResponseStatus, "text/plain", [], "cloud: no title (set WebTitle)");
            return true;
        }
        if (relative.Length == 0 || relative.Split('/').Any(p => p is "" or "." or ".."))
        {
            call.Respond(400, "text/plain", [], "cloud: bad path");
            return true;
        }
        var file = Path.Combine(Directory.GetCurrentDirectory(), RosPlugin.Settings.DataDir, "cloud", title.TitleId, relative);

        switch (method)
        {
            case "GET":
            case "HEAD":
                Read(call, file, relative);
                break;
            case "POST":
            case "PUT":
                Write(call, file, relative);
                break;
            case "DELETE":
                bool existed = File.Exists(file);
                if (existed && OwnerAllowed(call, relative))
                    File.Delete(file);
                Log.Information("[ros-cloud] DELETE {Path}{Note}", relative, existed ? "" : " (did not exist)");
                call.Respond(existed ? 200 : 404, "text/plain", [], "cloud delete");
                break;
            default:
                call.Respond(405, "text/plain", [], "cloud: method not allowed");
                break;
        }
        return true;
    }

    private static void Read(RosCall call, string file, string relative)
    {
        if (!File.Exists(file))
        {
            Log.Information("[ros-cloud] GET {Path}: no such file", relative);
            call.Respond(404, "text/plain", [], "cloud: no file");
            return;
        }
        var modified = File.GetLastWriteTimeUtc(file);
        if (call.Sender.Headers.TryGetValue("if-modified-since", out var since)
            && DateTime.TryParse(since, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var sinceUtc)
            && modified <= sinceUtc.AddSeconds(1))
        {
            call.Respond(304, "text/plain", [], "cloud: not modified");
            return;
        }
        var bytes = File.ReadAllBytes(file);
        Log.Information("[ros-cloud] GET {Path}: {Len} bytes", relative, bytes.Length);
        call.Respond(200, "application/octet-stream", call.Sender.Request.Method == "HEAD" ? [] : bytes, file,
            ("Last-Modified", modified.ToString("R")));
    }

    private static void Write(RosCall call, string file, string relative)
    {
        if (!OwnerAllowed(call, relative))
        {
            call.Respond(403, "text/plain", [], "cloud: not this member's space");
            return;
        }
        var content = FileField(call) ?? call.Payload;
        if (content.Length > RosPlugin.Settings.Cloud.MaxFileBytes)
        {
            Log.Warning("[ros-cloud] {Method} {Path}: {Len} bytes is over MaxFileBytes", call.Method, relative, content.Length);
            call.Respond(413, "text/plain", [], "cloud: too large");
            return;
        }
        bool append = call.Sender.Request.Url.Contains("append=1", StringComparison.OrdinalIgnoreCase);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        if (append)
        {
            using var stream = new FileStream(file, FileMode.Append);
            stream.Write(content);
        }
        else
        {
            var temp = file + ".tmp";
            File.WriteAllBytes(temp, content);
            File.Move(temp, file, overwrite: true);
        }
        Log.Information("[ros-cloud] {Method} {Path}: {Len} bytes {How} (by {Who})", call.Method, relative, content.Length,
            append ? "appended" : "stored", call.Session?.Account.ToString() ?? "no session");
        if (call.FindResponse() is { } reply)
            call.Respond(200, reply.ContentType, reply.Body, reply.Path);
        else
            call.Respond(200, "text/plain", [], "cloud: stored");
    }

    /// <summary>
    /// A write under members/&lt;platform&gt;/&lt;id&gt;/ by someone else's session,
    /// when <see cref="CloudSettings.EnforceMemberOwnership"/> is on. Off, it
    /// is logged so the id the client uses can be checked against captures.
    /// </summary>
    private static bool OwnerAllowed(RosCall call, string relative)
    {
        var parts = relative.Split('/');
        if (parts.Length < 3 || !parts[0].Equals("members", StringComparison.OrdinalIgnoreCase))
            return true;
        var account = call.Session?.Account;
        bool mine = account is not null
                    && (parts[2] == account.RockstarId.ToString()
                        || parts[2] == account.PlayerAccountId.ToString()
                        || account.Identities.Contains($"{parts[1]}:{parts[2]}", StringComparer.OrdinalIgnoreCase));
        if (mine)
            return true;
        if (OwnershipNotes.First($"{parts[1]}/{parts[2]}", () => { }))
            Log.Warning("[ros-cloud] write to members/{Platform}/{Id} by {Who}: not recognised as theirs{Action}",
                parts[1], parts[2], account?.ToString() ?? "no session",
                RosPlugin.Settings.Cloud.EnforceMemberOwnership ? "; refused" : "; allowed (EnforceMemberOwnership is off)");
        return !RosPlugin.Settings.Cloud.EnforceMemberOwnership;
    }

    private static readonly LogOnce OwnershipNotes = new(256);

    /// <summary>
    /// The "fileField" part of a multipart/form-data body (GTA V sends
    /// 'Content-Disposition: form-data; name="fileField"; filename="…"'), or
    /// null when the body is not multipart.
    /// </summary>
    private static byte[]? FileField(RosCall call)
    {
        if (!call.Sender.Headers.TryGetValue("content-type", out var type)
            || !type.StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase))
            return null;
        var marker = type.Split(';').Select(p => p.Trim()).FirstOrDefault(p => p.StartsWith("boundary=", StringComparison.OrdinalIgnoreCase));
        if (marker is null)
            return null;
        var boundary = Encoding.ASCII.GetBytes("--" + marker["boundary=".Length..].Trim('"'));
        var body = call.Payload.AsSpan();
        int start = body.IndexOf(boundary);
        while (start >= 0)
        {
            var rest = body[(start + boundary.Length)..];
            int headerEnd = rest.IndexOf("\r\n\r\n"u8);
            if (headerEnd < 0)
                return null;
            var headers = Encoding.ASCII.GetString(rest[..headerEnd]);
            var content = rest[(headerEnd + 4)..];
            int end = content.IndexOf(boundary);
            if (end < 0)
                return null;
            var part = content[..end];
            if (part.EndsWith("\r\n"u8))
                part = part[..^2];
            if (headers.Contains("name=\"fileField\"", StringComparison.OrdinalIgnoreCase))
                return part.ToArray();
            start = start + boundary.Length + headerEnd + 4 + end;
        }
        return null;
    }
}
