using Plugin.RockstarServer.Ros.Accounts;
using ServerShared.Titles;
using System.Text;

namespace Plugin.RockstarServer.Ros;

/// <summary>
/// One request to a ROS host. Web-service calls have the shape
/// /&lt;title&gt;/&lt;version&gt;/&lt;root&gt;/&lt;Service&gt;.asmx/&lt;Method&gt; (GTAIV.exe "%s/%d/%s/%s",
/// GTA V PS3 "%s/%d/gameservices/%s"), on host "&lt;env&gt;.ros.rockstargames.com";
/// cloud storage requests (…/cloudservices/…) come through here too, with
/// <see cref="Root"/> "cloudservices". See docs/PROTOCOL.md.
/// </summary>
internal sealed class RosCall
{
    /// <summary>The web-service path roots clients are seen to use. Anything else is not a web-service call.</summary>
    public static readonly HashSet<string> Roots = new(StringComparer.OrdinalIgnoreCase)
    {
        "gameservices", "launcherservices", "wcfgameservices",
    };

    public required string RosTitle { get; init; }
    public required string Version { get; init; }
    public required string Root { get; init; }
    public required string Service { get; init; }
    public required string Method { get; init; }
    public required ServerSender Sender { get; init; }

    public TitleDescriptor? Title { get; private set; }

    /// <summary>The URL path, without the query.</summary>
    public string Path => Sender.Request.Url.Split('?')[0];

    public string Host
    {
        get
        {
            Sender.Headers.TryGetValue("host", out var host);
            return (host ?? "").Split(':')[0];
        }
    }

    /// <summary>
    /// The request's security flags, challenge, own HMAC and session key,
    /// which its decryption and the reply's crypto and HMAC follow.
    /// </summary>
    public RosSecurityContext Security { get; private set; } = RosSecurityContext.Plain;

    /// <summary>
    /// The session named by ros-SessionTicket (or, on cloud requests,
    /// Scs-Ticket), or null for a client that is not signed in or whose
    /// session the server no longer has.
    /// </summary>
    public RosSession? Session { get; private set; }

    /// <summary>
    /// True once <see cref="Capture"/> has decrypted the request. The client
    /// then expects a 2xx reply encrypted the same way: it reads 2xx bodies in
    /// the mode the request was sent in (GTA IV [req+0x224] copied to
    /// [req+0x220] at 0x6FFF22; GTA V PS3 the same offsets, 0xd6c9f4) and
    /// 4xx/5xx bodies as plaintext.
    /// </summary>
    public bool RequestEncrypted { get; private set; }

    /// <summary>
    /// The request's form fields once <see cref="Capture"/> has read them
    /// (decrypted first when needed), or the query string's for a GET.
    /// </summary>
    public IReadOnlyList<(string Key, string Value)> Form { get; private set; } = [];

    /// <summary>The request payload after de-chunking and decryption.</summary>
    public byte[] Payload { get; private set; } = [];

    /// <summary>The first value of form field <paramref name="key"/>, or null.</summary>
    public string? Field(string key) =>
        Form.Where(f => string.Equals(f.Key, key, StringComparison.Ordinal)).Select(f => f.Value).FirstOrDefault();

    // Capture file stem, so the response can be written beside the request.
    private string? _captureStem;

    public override string ToString() => Roots.Contains(Root)
        ? $"/{RosTitle}/{Version}/{Root}/{Service}/{Method}"
        : Path;

    /// <summary>"&lt;Service&gt;/&lt;Method&gt;", as settings name a call.</summary>
    public string ServiceMethod => $"{Service}/{Method}";

    /// <summary>Null when the matched path is not a web-service call, so the route can decline it.</summary>
    public static RosCall? From(ServerSender sender)
    {
        var p = sender.Parameters;
        if (!p.TryGetValue("rosRoot", out var root) || !Roots.Contains(root))
            return null;
        var call = new RosCall
        {
            RosTitle = p.GetValueOrDefault("rosTitle", ""),
            Version = p.GetValueOrDefault("rosVersion", ""),
            Root = root,
            Service = p.GetValueOrDefault("rosService", ""),
            Method = p.GetValueOrDefault("rosMethod", ""),
            Sender = sender,
        };
        call.Title = call.ResolveTitle();
        call.ReadSecurity();
        return call;
    }

    /// <summary>
    /// A request outside the web-service shape (cloud storage), for a title
    /// already worked out from its host or path.
    /// </summary>
    public static RosCall ForPath(ServerSender sender, TitleDescriptor? title, string root, string service, string method)
    {
        var call = new RosCall
        {
            RosTitle = title is null ? "" : RosTitleNameOf(title) ?? "",
            Version = "",
            Root = root,
            Service = service,
            Method = method,
            Sender = sender,
        };
        call.Title = title;
        call.ReadSecurity();
        return call;
    }

    /// <summary>The ROS title name (TitleMap key) that maps to <paramref name="title"/>.</summary>
    private static string? RosTitleNameOf(TitleDescriptor title) =>
        RosPlugin.Settings.TitleMap.FirstOrDefault(kv => string.Equals(kv.Value, title.TitleId, StringComparison.OrdinalIgnoreCase)).Key;

    private TitleDescriptor? ResolveTitle()
    {
        var id = RosPlugin.Settings.TitleMap
            .FirstOrDefault(kv => string.Equals(kv.Key, RosTitle, StringComparison.OrdinalIgnoreCase)).Value;
        if (id is not null)
        {
            var mapped = TitleRegistry.ById(id);
            if (mapped is null)
                Log.Warning("[ros] TitleMap sends '{RosTitle}' to '{Id}', which is not in Configs/{File}",
                    RosTitle, id, TitleRegistry.ConfigFileName);
            return mapped;
        }

        var ros = TitleRegistry.All.Where(t => string.Equals(t.ProtocolFamily, "ros", StringComparison.OrdinalIgnoreCase)).ToList();
        if (ros.Count == 1)
        {
            if (UnmappedTitles.First(RosTitle, () => { }))
                Log.Warning("[ros] ROS title '{RosTitle}' (version {Version}) is not in TitleMap; using {Title}, "
                          + "the only title with ProtocolFamily \"ros\". Add it to TitleMap to make this explicit.",
                    RosTitle, Version, ros[0]);
            return ros[0];
        }
        Log.Warning("[ros] ROS title '{RosTitle}' is not in TitleMap and {Count} titles have ProtocolFamily \"ros\"; "
                  + "cannot tell which one this is", RosTitle, ros.Count);
        return null;
    }

    private static readonly LogOnce UnmappedTitles = new(64);

    /// <summary>A request header; ModdableWebServer keys them lower-cased.</summary>
    private string? Header(string name) => Sender.Headers.TryGetValue(name.ToLowerInvariant(), out var value) ? value : null;

    private void ReadSecurity()
    {
        var flagsText = Header("ros-SecurityFlags");
        int.TryParse(flagsText, out int flags);
        Session = RosPlugin.Sessions.BySessionTicket(Header("ros-SessionTicket"))
                  ?? RosPlugin.Sessions.ByTicket(Header("Scs-Ticket"));
        bool mix = Session is not null
                   && !RosPlugin.Settings.NoSessionKeyMixing.Contains(RosTitle, StringComparer.OrdinalIgnoreCase);
        Security = new RosSecurityContext(
            (RosSecurityFlags)flags,
            Base64OrEmpty(Header("ros-Challenge")),
            Base64OrEmpty(Header("ros-HeadersHmac")),
            mix ? Session!.SessionKey : null);
        if (Header("ros-SessionTicket") is { Length: > 0 } && Session is null)
            Log.Information("[ros] {Call}: ros-SessionTicket names no live session (server restarted or it expired); "
                          + "answering without a session key", ToString());
    }

    private static byte[] Base64OrEmpty(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return [];
        try { return Convert.FromBase64String(text); }
        catch (FormatException) { return []; }
    }

    private static readonly (string Extension, string ContentType)[] ResponseKinds =
    [
        (".xml", "text/xml; charset=utf-8"),
        (".json", "application/json; charset=utf-8"),
        (".bin", "application/octet-stream"),
    ];

    /// <summary>
    /// The response file for this call, read fresh every time so an edit is
    /// picked up on the client's next attempt without a restart.
    /// </summary>
    public (byte[] Body, string ContentType, string Path)? FindResponse()
    {
        if (Title is null || string.IsNullOrWhiteSpace(Title.ResourceDir))
            return null;
        var dir = System.IO.Path.Combine(Directory.GetCurrentDirectory(), Title.ResourceDir, "ros", Root, Service);
        foreach (var (extension, contentType) in ResponseKinds)
        {
            var path = System.IO.Path.Combine(dir, Method + extension);
            if (File.Exists(path))
                return (File.ReadAllBytes(path), contentType, path);
        }
        return null;
    }

    public string ResponseDir => Title is null || string.IsNullOrWhiteSpace(Title.ResourceDir)
        ? "(no title)"
        : System.IO.Path.Combine(Title.ResourceDir, "ros", Root, Service);

    /// <summary>
    /// Logs the request, decrypts it when it is encrypted, reads its form
    /// fields, and writes all of it to the capture directory.
    /// </summary>
    public void Capture()
    {
        var request = Sender.Request;
        byte[] body = Body(out string framing);
        bool text = LooksLikeText(body);

        Log.Information("[ros] {Method} {Call} host={Host} title={Title} flags={Flags} session={Session} body={Len} bytes ({Kind})",
            request.Method, ToString(), Host, Title?.ToString() ?? "?", (int)Security.Flags,
            Session?.Account.ToString() ?? "none", body.Length,
            body.Length == 0 ? "empty" : text ? "text" : "binary, possibly encrypted");
        foreach (var h in Sender.Headers.OrderBy(h => h.Key))
            Log.Debug("[ros]   {Key}: {Value}", h.Key, IsCredential(h.Key) ? $"({h.Value.Length} characters, not logged)" : h.Value);
        CheckRequestHmac();

        var decrypted = Decrypt(body);
        if (decrypted is { } d)
        {
            bool form = LooksLikeText(d.Payload);
            if (d.TrailerValid || form)
            {
                Log.Information("[ros]   decrypted with the {RosTitle} platform key{Session}: {Len} bytes, trailer {Trailer}",
                    RosTitle, Security.SessionKey is null ? "" : " and session key", d.Payload.Length, d.Trailer);
                body = d.Payload;
                text = form;
                RequestEncrypted = true;
            }
            else
            {
                // A binary body that is not ROS-encrypted (or is, under a key
                // the server does not have): keep it as received.
                Log.Information("[ros]   binary body is not encrypted under the {RosTitle} key (no trailer matched); kept as received",
                    RosTitle);
                decrypted = null;
            }
        }
        Payload = body;
        var fields = FormFields(body, text);
        Form = fields;
        foreach (var (key, value) in fields)
            Log.Information("[ros]   form {Key} = {Value}", key, IsCredential(key)
                ? $"({value.Length} characters, not logged)"
                : Truncate(value, MaxLoggedFieldLength));
        if (body.Length > 0 && fields.Count == 0)
            Log.Debug("[ros]   body: {Body}", text
                ? Truncate(Encoding.UTF8.GetString(body), 2048)
                : Convert.ToHexString(body, 0, Math.Min(body.Length, 256)) + (body.Length > 256 ? " …" : ""));

        var dir = RosPlugin.Settings.CaptureDir;
        if (string.IsNullOrWhiteSpace(dir))
            return;
        try
        {
            Directory.CreateDirectory(dir);
            var name = Roots.Contains(Root) ? $"{Root}_{Service}_{Method}" : $"web_{Path.Trim('/')}";
            var stem = System.IO.Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}_{Sanitize(name)}");
            var head = new StringBuilder()
                .Append(request.Method).Append(' ').Append(request.Url).Append(' ').AppendLine(request.Protocol);
            foreach (var h in Sender.Headers.OrderBy(h => h.Key))
                head.Append(h.Key).Append(": ").AppendLine(h.Value);
            head.Append("# body in .req.bin: ").AppendLine(framing);
            head.Append("# session: ").AppendLine(Session?.Account.ToString() ?? "none");
            if (decrypted is { } dec)
                head.Append("# decrypted into .req.dec: ").Append(dec.Payload.Length)
                    .Append(" bytes, trailer ").AppendLine(dec.Trailer.ToString());
            foreach (var (key, value) in fields)
                head.Append("# form ").Append(key).Append(" = ").AppendLine(value);
            File.WriteAllText(stem + ".req.txt", head.ToString());
            _captureStem = stem;
            File.WriteAllBytes(stem + ".req.bin", Body(out _));
            if (decrypted is { } plain)
                File.WriteAllBytes(stem + ".req.dec", plain.Payload);
        }
        catch (Exception e)
        {
            Log.Warning(e, "[ros] could not write capture to {Dir}", dir);
        }
    }

    /// <summary>
    /// Checks the request's ros-HeadersHmac, for the log only: a mismatch
    /// means the server's idea of the key or the field order is wrong, and
    /// the reply's HMAC (which covers this one) is still sent.
    /// </summary>
    private void CheckRequestHmac()
    {
        if (!Security.Flags.HasFlag(RosSecurityFlags.RequestHmac) || Security.RequestHmac.Length == 0)
            return;
        var crypto = RosPlugin.CryptoFor(RosTitle);
        if (crypto is null)
            return;
        var expected = crypto.RequestHeadersHmac(Security, Sender.Request.Method, Path,
            Header("ros-SecurityFlags") ?? "", Header("ros-SessionTicket"), Header("ros-Challenge"));
        bool ok = expected.AsSpan().SequenceEqual(Security.RequestHmac);
        if (ok)
            Log.Debug("[ros]   request ros-HeadersHmac verified");
        else if (RequestHmacMismatch.First(ServiceMethod, () => { }))
            Log.Warning("[ros]   {Call}: request ros-HeadersHmac does not match the server's computation "
                      + "(key or field order differs; reported once per call)", ToString());
    }

    private static readonly LogOnce RequestHmacMismatch = new(256);

    /// <summary>
    /// The body to send for a 2xx reply: <paramref name="plain"/> encrypted
    /// when the client will read it encrypted, otherwise as is.
    /// <paramref name="note"/> says which, for the log.
    /// </summary>
    public byte[] ResponseBody(byte[] plain, out string note)
    {
        bool encrypt = RequestEncrypted
                       || (Sender.Request.Method is "GET" or "HEAD"
                           && RosPlugin.Settings.EncryptedHostSuffix is { Length: > 0 } suffix
                           && Host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
        if (!encrypt)
        {
            note = "plaintext, as the request was";
            return plain;
        }
        var crypto = RosPlugin.CryptoFor(RosTitle);
        if (crypto is null)
        {
            note = "plaintext: no platform key to encrypt with (the client will reject it)";
            return plain;
        }
        var wire = crypto.EncryptResponse(plain, Security);
        note = $"encrypted ({(Security.Flags.HasFlag(RosSecurityFlags.BlockHmac) ? "HMAC" : "SHA-1")} blocks"
             + $"{(Security.SessionKey is null ? "" : ", session key")}), {wire.Length} bytes on the wire";
        return wire;
    }

    /// <summary>
    /// Sends the reply: <paramref name="plain"/> encrypted as the client
    /// expects for a 2xx, with ros-HeadersHmac whenever the request carried
    /// security flags, and writes it beside the request's capture.
    /// </summary>
    public void Respond(int status, string contentType, byte[] plain, string source,
        params (string Name, string Value)[] headers)
    {
        byte[] body;
        string note;
        if (status is >= 200 and < 300)
            body = ResponseBody(plain, out note);
        else
        {
            body = plain;
            note = "plaintext (not a 2xx)";
        }
        Log.Information("[ros] {Call} <- {Status} {Source} ({Len} bytes, {Note})", ToString(), status, source, plain.Length, note);
        CaptureResponse(status, contentType, source, plain, body);
        var response = Sender.Response.Clear().SetBegin(status);
        if (body.Length > 0 || status is >= 200 and < 300)
            response.SetHeader("Content-Type", contentType);
        foreach (var (name, value) in headers)
            response.SetHeader(name, value);
        if (Security.Flags != RosSecurityFlags.None && RosPlugin.CryptoFor(RosTitle) is { } crypto)
            response.SetHeader("ros-HeadersHmac", Convert.ToBase64String(crypto.ResponseHeadersHmac(Security, status)));
        response.SetBody(body);
        Sender.SendResponse();
    }

    /// <summary>
    /// Writes the response next to the request's capture: .resp.txt (status,
    /// headers and where it came from), .resp.dec (the plaintext) and
    /// .resp.bin (the bytes sent) when it was encrypted.
    /// </summary>
    public void CaptureResponse(int status, string contentType, string source, byte[] plain, byte[] wire)
    {
        if (_captureStem is null)
            return;
        try
        {
            var head = new StringBuilder()
                .Append(status).AppendLine()
                .Append("Content-Type: ").AppendLine(contentType)
                .Append("# from ").AppendLine(source)
                .Append("# plaintext in .resp.dec: ").Append(plain.Length).AppendLine(" bytes");
            if (!ReferenceEquals(plain, wire))
                head.Append("# encrypted in .resp.bin: ").Append(wire.Length).AppendLine(" bytes");
            File.WriteAllText(_captureStem + ".resp.txt", head.ToString());
            File.WriteAllBytes(_captureStem + ".resp.dec", plain);
            if (!ReferenceEquals(plain, wire))
                File.WriteAllBytes(_captureStem + ".resp.bin", wire);
        }
        catch (Exception e)
        {
            Log.Warning(e, "[ros] could not write the response capture for {Call}", ToString());
        }
    }

    /// <summary>
    /// The request payload with any chunked framing removed. A chunked body
    /// that does not decode is returned raw, and <paramref name="framing"/>
    /// says which of the two it is.
    /// </summary>
    public byte[] Body(out string framing)
    {
        byte[] raw = Sender.Request.BodyBytes;
        if (!Sender.Headers.TryGetValue("transfer-encoding", out var te)
            || !te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            framing = $"{raw.Length} bytes as sent";
            return raw;
        }
        var payload = ChunkedBody.Decode(raw, out var sizes);
        if (payload is null)
        {
            Log.Warning("[ros] {Call}: chunked body did not decode ({Len} raw bytes); kept raw", ToString(), raw.Length);
            framing = $"{raw.Length} raw bytes; chunked framing did not decode, kept as received";
            return raw;
        }
        framing = $"{payload.Length} bytes, de-chunked from chunks of {string.Join("+", sizes)}";
        return payload;
    }

    /// <summary>
    /// The body decrypted with this title's platform key, or null when there
    /// is no key for it, the body is plaintext, or it is too short to be a
    /// ROS message.
    /// </summary>
    private RosCrypto.Decrypted? Decrypt(byte[] body)
    {
        if (body.Length == 0 || LooksLikeText(body))
            return null;
        var crypto = RosPlugin.CryptoFor(RosTitle);
        return crypto?.DecryptRequest(body, Security);
    }

    /// <summary>
    /// Longest form value written to the log; the capture file keeps it whole.
    /// </summary>
    private const int MaxLoggedFieldLength = 512;

    /// <summary>
    /// The decoded fields of an application/x-www-form-urlencoded body, in
    /// order, or of the query string when the body is empty; empty for
    /// anything else.
    /// </summary>
    public List<(string Key, string Value)> FormFields(byte[] body, bool text)
    {
        var fields = new List<(string, string)>();
        string? source = null;
        if (body.Length == 0)
        {
            var url = Sender.Request.Url;
            int q = url.IndexOf('?');
            if (q >= 0)
                source = url[(q + 1)..];
        }
        else if (text && (!Sender.Headers.TryGetValue("content-type", out var type)
                          || type.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
                          || RequestEncrypted))
            source = Encoding.UTF8.GetString(body);
        if (source is null)
            return fields;
        var parsed = System.Web.HttpUtility.ParseQueryString(source);
        foreach (string? key in parsed.AllKeys)
            foreach (var value in parsed.GetValues(key) ?? [])
                fields.Add((key ?? "", value));
        return fields;
    }

    /// <summary>
    /// Form fields and headers that carry a credential (tickets, the NP
    /// ticket, passwords), kept out of the log. The capture files still hold
    /// them.
    /// </summary>
    private static bool IsCredential(string key) =>
        key.Equals("ticket", StringComparison.OrdinalIgnoreCase)
        || key.Equals("npTicket", StringComparison.OrdinalIgnoreCase)
        || key.Equals("password", StringComparison.OrdinalIgnoreCase)
        || key.Equals("ros-SessionTicket", StringComparison.OrdinalIgnoreCase)
        || key.Equals("Scs-Ticket", StringComparison.OrdinalIgnoreCase);

    public static bool LooksLikeText(byte[] body)
    {
        if (body.Length == 0)
            return true;
        int printable = body.Count(b => b is >= 0x20 and < 0x7f or (byte)'\r' or (byte)'\n' or (byte)'\t');
        return printable >= body.Length * 0.95;
    }

    private static string Truncate(string s, int max) => s.Length > max ? s[..max] + " …(truncated)" : s;

    private static string Sanitize(string s)
    {
        var clean = string.Concat(s.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '_'));
        return clean.Length > 120 ? clean[..120] : clean;
    }
}
