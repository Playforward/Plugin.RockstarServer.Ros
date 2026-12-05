using Plugin.RockstarServer.Ros.Services;
using ServerShared.Titles;

namespace Plugin.RockstarServer.Ros.Routes;

/// <summary>
/// Everything a ROS client asks a <see cref="RosSettings.WebHosts"/> host for
/// that is not a /&lt;title&gt;/&lt;version&gt;/gameservices/&lt;service&gt;/&lt;method&gt;
/// call: cloud storage (any path with a "cloudservices" segment, see
/// <see cref="CloudStorage"/>) and any path not identified yet. GTA V builds
/// these on the same host as its web services (prod.ros.rockstargames.com
/// unless the ticket's Services list says otherwise).
///
/// An unidentified request is captured like a ROS call and answered from
/// &lt;ResourceDir&gt;/ros/web/&lt;path&gt;[.xml|.json|.bin] once such a file exists,
/// otherwise with <see cref="RosSettings.MissingResponseStatus"/>. The router
/// has no wildcard, so one route per depth matches up to sixteen path
/// segments; each declines a request whose Host is not a WebHost, so other
/// plugins on the listener keep theirs.
/// </summary>
internal static class WebRequests
{
    private const string P16 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}/{p12}/{p13}/{p14}/{p15}/{p16}?{!args}";
    private const string P15 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}/{p12}/{p13}/{p14}/{p15}?{!args}";
    private const string P14 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}/{p12}/{p13}/{p14}?{!args}";
    private const string P13 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}/{p12}/{p13}?{!args}";
    private const string P12 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}/{p12}?{!args}";
    private const string P11 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}/{p11}?{!args}";
    private const string P10 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}/{p10}?{!args}";
    private const string P9 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}/{p9}?{!args}";
    private const string P8 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}?{!args}";
    private const string P7 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}?{!args}";
    private const string P6 = "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}?{!args}";
    private const string P5 = "/{p1}/{p2}/{p3}/{p4}/{p5}?{!args}";
    private const string P4 = "/{p1}/{p2}/{p3}/{p4}?{!args}";
    private const string P3 = "/{p1}/{p2}/{p3}?{!args}";
    private const string P2 = "/{p1}/{p2}?{!args}";
    private const string P1 = "/{p1}?{!args}";

    [HTTP("GET", P1)] [HTTP("POST", P1)] [HTTP("PUT", P1)] [HTTP("DELETE", P1)] [HTTP("HEAD", P1)]
    [HTTP("GET", P2)] [HTTP("POST", P2)] [HTTP("PUT", P2)] [HTTP("DELETE", P2)] [HTTP("HEAD", P2)]
    [HTTP("GET", P3)] [HTTP("POST", P3)] [HTTP("PUT", P3)] [HTTP("DELETE", P3)] [HTTP("HEAD", P3)]
    [HTTP("GET", P4)] [HTTP("POST", P4)] [HTTP("PUT", P4)] [HTTP("DELETE", P4)] [HTTP("HEAD", P4)]
    [HTTP("GET", P5)] [HTTP("POST", P5)] [HTTP("PUT", P5)] [HTTP("DELETE", P5)] [HTTP("HEAD", P5)]
    [HTTP("GET", P6)] [HTTP("POST", P6)] [HTTP("PUT", P6)] [HTTP("DELETE", P6)] [HTTP("HEAD", P6)]
    [HTTP("GET", P7)] [HTTP("POST", P7)] [HTTP("PUT", P7)] [HTTP("DELETE", P7)] [HTTP("HEAD", P7)]
    [HTTP("GET", P8)] [HTTP("POST", P8)] [HTTP("PUT", P8)] [HTTP("DELETE", P8)] [HTTP("HEAD", P8)]
    [HTTP("GET", P9)] [HTTP("POST", P9)] [HTTP("PUT", P9)] [HTTP("DELETE", P9)] [HTTP("HEAD", P9)]
    [HTTP("GET", P10)] [HTTP("POST", P10)] [HTTP("PUT", P10)] [HTTP("DELETE", P10)] [HTTP("HEAD", P10)]
    [HTTP("GET", P11)] [HTTP("POST", P11)] [HTTP("PUT", P11)] [HTTP("DELETE", P11)] [HTTP("HEAD", P11)]
    [HTTP("GET", P12)] [HTTP("POST", P12)] [HTTP("PUT", P12)] [HTTP("DELETE", P12)] [HTTP("HEAD", P12)]
    [HTTP("GET", P13)] [HTTP("POST", P13)] [HTTP("PUT", P13)] [HTTP("DELETE", P13)] [HTTP("HEAD", P13)]
    [HTTP("GET", P14)] [HTTP("POST", P14)] [HTTP("PUT", P14)] [HTTP("DELETE", P14)] [HTTP("HEAD", P14)]
    [HTTP("GET", P15)] [HTTP("POST", P15)] [HTTP("PUT", P15)] [HTTP("DELETE", P15)] [HTTP("HEAD", P15)]
    [HTTP("GET", P16)] [HTTP("POST", P16)] [HTTP("PUT", P16)] [HTTP("DELETE", P16)] [HTTP("HEAD", P16)]
    public static bool Call(ServerSender s)
    {
        s.Headers.TryGetValue("host", out var hostHeader);
        var host = (hostHeader ?? "").Split(':')[0];
        if (!IsWebHost(host))
            return false;

        var path = s.Request.Url.Split('?')[0];
        var segments = path.Trim('/').Split('/');
        // The gameservices route is registered too; send its shape there so the
        // outcome does not depend on which route the server tries first.
        if (segments.Length == 5 && RosCall.Roots.Contains(segments[2]))
            return GameServices.Call(s);

        var title = TitleFor(segments);
        if (RosPlugin.Settings.Cloud.Enabled
            && segments.Any(x => x.Equals(CloudStorage.Segment, StringComparison.OrdinalIgnoreCase)))
            return CloudStorage.Handle(s, title, segments);

        var relative = path.Trim('/');
        var call = RosCall.ForPath(s, title, "web", segments[0], string.Join('/', segments[1..]));
        call.Capture();

        var found = FindResponse(title, relative);
        if (found is null)
        {
            if (Missing.First($"{host}/{relative}", () => { }))
                Log.Warning("[ros-web] no response for {Method} {Host}/{Path} yet: put one at {File}; answering {Status}",
                    s.Request.Method, host, relative, ResponseStem(title, relative) ?? "(no title: set WebTitle)",
                    RosPlugin.Settings.MissingResponseStatus);
            call.Respond(RosPlugin.Settings.MissingResponseStatus, "text/plain", [], "no response file");
            return true;
        }
        var (body, contentType, file) = found.Value;
        call.Respond(200, contentType, body, file);
        return true;
    }

    private static bool IsWebHost(string host) =>
        host.Length > 0 && RosPlugin.Settings.WebHosts.Any(h =>
            string.Equals(host, h, StringComparison.OrdinalIgnoreCase)
            || host.EndsWith("." + h, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The title a path names (any segment that is a TitleMap key), else
    /// <see cref="RosSettings.WebTitle"/>, else the only "ros" title.
    /// </summary>
    private static TitleDescriptor? TitleFor(string[] segments)
    {
        foreach (var segment in segments)
            if (RosPlugin.Settings.TitleMap.TryGetValue(segment, out var mapped))
                return TitleRegistry.ById(mapped);
        if (!string.IsNullOrWhiteSpace(RosPlugin.Settings.WebTitle))
            return TitleRegistry.ById(RosPlugin.Settings.WebTitle);
        var ros = TitleRegistry.All.Where(t => string.Equals(t.ProtocolFamily, "ros", StringComparison.OrdinalIgnoreCase)).ToList();
        return ros.Count == 1 ? ros[0] : null;
    }

    private static string? ResponseStem(TitleDescriptor? title, string relative) =>
        title is null || string.IsNullOrWhiteSpace(title.ResourceDir)
            ? null
            : Path.Combine(title.ResourceDir, "ros", "web", relative);

    /// <summary>Read fresh each time, so an edited file is used on the client's next try.</summary>
    private static (byte[] Body, string ContentType, string Path)? FindResponse(TitleDescriptor? title, string relative)
    {
        var stem = ResponseStem(title, relative);
        if (stem is null || relative.Split('/').Contains(".."))
            return null;
        stem = Path.Combine(Directory.GetCurrentDirectory(), stem);
        foreach (var (ext, type) in Kinds)
            if (File.Exists(stem + ext))
                return (File.ReadAllBytes(stem + ext), type, stem + ext);
        return null;
    }

    private static readonly (string Ext, string Type)[] Kinds =
    [
        (".xml", "text/xml; charset=utf-8"),
        (".json", "application/json; charset=utf-8"),
        (".bin", "application/octet-stream"),
        ("", "application/octet-stream"),
    ];

    private static readonly LogOnce Missing = new(512);
}
