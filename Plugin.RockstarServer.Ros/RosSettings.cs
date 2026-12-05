namespace Plugin.RockstarServer.Ros;

/// <summary>
/// Read from Configs/RockstarServer.RosConfig.json.
/// </summary>
public sealed class RosSettings
{
    /// <summary>
    /// The ROS title name in a request path (the first segment of
    /// /&lt;title&gt;/&lt;version&gt;/gameservices/...) mapped to the TitleId in
    /// Configs/Titles.json. GTA IV's ROS title is "gta4" (the string at
    /// 0xF6EDCC that the rlRosTitleId constructor copies in; version 11).
    /// An unmapped name falls back to the only title whose ProtocolFamily is
    /// "ros", with a warning, so a title not listed here is still served.
    /// </summary>
    public Dictionary<string, string> TitleMap { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["gta4"] = "grand-theft-auto-iv",
        // GTA V (PS3): rlRosTitleId's name is read from the game's config at
        // run time; "gta5" is the expected value (see RE-Work/gta5/NOTES.md).
        ["gta5"] = "grand-theft-auto-v",
    };

    /// <summary>
    /// Host names (exact, or any name ending in ".&lt;suffix&gt;") whose requests
    /// outside the /&lt;title&gt;/&lt;version&gt;/gameservices/ shape this plugin
    /// still takes: ROS cloud storage (cloudservices/..., /cloud/...) and
    /// anything not yet identified. They are captured and answered from
    /// files, see <see cref="WebTitle"/>. Requests for other hosts are left to
    /// other plugins on the same listener.
    /// </summary>
    public List<string> WebHosts { get; set; } = ["rockstargames.com"];

    /// <summary>
    /// TitleId (Configs/Titles.json) whose ResourceDir holds the response
    /// files for requests on <see cref="WebHosts"/> that do not name a ROS
    /// title in their path: &lt;ResourceDir&gt;/ros/web/&lt;path&gt;[.xml|.json|.bin].
    /// Empty uses the only title whose ProtocolFamily is "ros"; with several
    /// such titles and no WebTitle, those requests are captured and get
    /// <see cref="MissingResponseStatus"/>.
    /// </summary>
    public string WebTitle { get; set; } = "";

    /// <summary>
    /// Every ROS request is written to this directory (request line, headers,
    /// raw body) so the protocol can be worked out offline. Empty disables it.
    /// </summary>
    public string CaptureDir { get; set; } = "Captures/ros";

    /// <summary>
    /// Status sent when no response file exists for a call yet. 404 keeps the
    /// client on its own failure path instead of feeding it a guessed body.
    /// </summary>
    public int MissingResponseStatus { get; set; } = 404;

    /// <summary>
    /// ROS title name to that title's platform key: the base64 string the
    /// game decodes into its ROS crypto keys (GTA IV: the 88-character string
    /// at 0xF6ED38 in GTAIV.exe 1.2.0.59). It is Rockstar's secret, taken from
    /// the operator's own copy of the game, so it is never shipped in code or
    /// in the titles repo. Without one, bodies are captured but not decrypted.
    /// </summary>
    public Dictionary<string, string> PlatformKeys { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// matchmaking.asmx (Advertise, Update, Unadvertise, Find), answered from
    /// live state instead of files. See docs/PROTOCOL.md, "Matchmaking".
    /// </summary>
    public MatchmakingSettings Matchmaking { get; set; } = new();

    /// <summary>
    /// ROS title names whose client leaves the session key out of the body
    /// crypto and header HMACs even when signed in. GTA IV does so only
    /// because mp_gate.asi's ignore_session_key patches it to; every
    /// unpatched rline client mixes the key in.
    /// </summary>
    public List<string> NoSessionKeyMixing { get; set; } = ["gta4"];

    /// <summary>
    /// Host suffix whose requests the client always runs through the body
    /// crypto (GTA V PS3 0xd3eb5c: any host containing
    /// "ros.rockstargames.com"). A GET carries no body to tell from, so its
    /// reply is encrypted when its host ends with this and the title has a
    /// platform key. Empty: only replies to encrypted requests are.
    /// </summary>
    public string EncryptedHostSuffix { get; set; } = "ros.rockstargames.com";

    /// <summary>Accounts (accounts.json) and cloud files live here.</summary>
    public string DataDir { get; set; } = "Data/ros";

    /// <summary>auth.asmx/CreateTicket*: sign-in and what the ticket says.</summary>
    public AuthSettings Auth { get; set; } = new();

    /// <summary>GeoLocation.asmx/GetLocationInfoFromIP.</summary>
    public GeoLocationSettings GeoLocation { get; set; } = new();

    /// <summary>
    /// "&lt;Service&gt;.asmx/&lt;Method&gt;" calls answered with a bare success
    /// (Status 1, nothing else) when there is no response file for them.
    /// Only for calls whose reply the client reads nothing from but the
    /// status, such as telemetry uploads.
    /// </summary>
    public List<string> AlwaysSucceed { get; set; } =
    [
        "Telemetry.asmx/SubmitCompressed",
        "Telemetry.asmx/SubmitRealTime",
    ];

    /// <summary>ROS cloud storage (…/cloudservices/…).</summary>
    public CloudSettings Cloud { get; set; } = new();
}

public sealed class AuthSettings
{
    /// <summary>Answer CreateTicket* calls live. Off, they fall back to response files.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Ticket field SecsUntilExpiration, and how long the server keeps the session.</summary>
    public int TicketLifetimeSeconds { get; set; } = 86400;

    /// <summary>RockstarId (and PlayerAccountId) given to the first account; later ones count up.</summary>
    public long FirstRockstarId { get; set; } = 100000;

    /// <summary>
    /// Ticket field DisabledSecurityFlags: security flag bits the client drops
    /// from every later request (it sends requested &amp; ~this). 0 keeps all of
    /// them on; the server handles every bit it has seen.
    /// </summary>
    public int DisabledSecurityFlags { get; set; }

    /// <summary>
    /// Ticket field Privileges, a csv of privilege ids. Rockstar never
    /// published what each id grants; this is the list a real PC ticket
    /// carried (as quoted by FiveM's SCUIStub.cpp).
    /// </summary>
    public string Privileges { get; set; } = "1,2,3,4,5,6,8,9,10,11,14,15,16,17,18,19,21,22,27,29,30";

    /// <summary>
    /// Ticket field SslServices: service paths the client must then call over
    /// https. Empty keeps every call on plain http, which is all this server
    /// can answer without a certificate the game trusts.
    /// </summary>
    public List<string> SslServices { get; set; } = [];

    /// <summary>
    /// Ticket field Services: endpoint path to host, for services that live on
    /// another host. Empty sends every call to the host that issued the ticket.
    /// </summary>
    public Dictionary<string, string> ServiceHosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ticket field Region (an int; its meaning is not known).</summary>
    public int Region { get; set; } = 1;

    public int Age { get; set; } = 18;

    public string CountryCode { get; set; } = "US";

    public string LanguageCode { get; set; } = "en";

    public string AvatarUrl { get; set; } = "";
}

public sealed class GeoLocationSettings
{
    /// <summary>Answer GetLocationInfoFromIP live. Off, it falls back to response files.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>LocInfo's RegionCode attribute (an int; matchmaking groups players by it).</summary>
    public int RegionCode { get; set; } = 1;

    public double Latitude { get; set; }

    public double Longitude { get; set; }

    /// <summary>LocInfo's CountryCode attribute; the client keeps 2 characters and a terminator.</summary>
    public string CountryCode { get; set; } = "US";

    /// <summary>
    /// Relay servers ("ip:port") offered in RelaysList, which peers fall back
    /// to when they cannot reach each other directly. Empty offers none.
    /// </summary>
    public List<string> Relays { get; set; } = [];
}

public sealed class CloudSettings
{
    /// <summary>Serve …/cloudservices/… from &lt;DataDir&gt;/cloud. Off, those paths fall back to response files.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Largest file a client may store, in bytes.</summary>
    public int MaxFileBytes { get; set; } = 4 * 1024 * 1024;

    /// <summary>
    /// Refuse a write under members/&lt;platform&gt;/&lt;id&gt;/ unless the request's
    /// session belongs to that member. Off until the id a client uses in that
    /// path has been confirmed from a capture.
    /// </summary>
    public bool EnforceMemberOwnership { get; set; }
}

public sealed class MatchmakingSettings
{
    /// <summary>
    /// Answer the four matchmaking calls from the in-memory match list. Off,
    /// they fall back to response files like every other call.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// A match nobody has advertised or updated for this long is dropped, so
    /// a host that crashed without Unadvertise stops being offered. Every
    /// Update refreshes it, but GTA IV sends no heartbeat: Update comes only
    /// when the match changes, and a live host was seen silent for 8 minutes
    /// (2026-10-15). Too short hides live matches; a host's next Update
    /// brings its match back either way.
    /// </summary>
    public int StaleAfterSeconds { get; set; } = 3600;

    /// <summary>
    /// Most matches held per ROS title. Advertise is refused (with a ROS
    /// error) beyond it rather than evicting a live match.
    /// </summary>
    public int MaxMatches { get; set; } = 1024;

    /// <summary>
    /// Attribute value meaning "unset / any" on either side of a Find
    /// filter. GTA IV advertises -1 for every MMATTR_* it does not set, and
    /// its Find asks for MMATTR_MATCH_STATUS 1 while hosts advertise -1, so
    /// without a wildcard a plain equality filter would find nobody.
    /// </summary>
    public long WildcardValue { get; set; } = -1;

    /// <summary>
    /// Attributes a Find filter is not matched on at all. Rockstar defined
    /// each named filter ("Main") server side and those rules were never
    /// published, so this is the knob for trial and error.
    /// </summary>
    public List<string> IgnoredFilterAttributes { get; set; } = [];

    /// <summary>
    /// The attribute holding a match's state. GTA IV advertises -1, then 0
    /// in the lobby, then 1 and 2 as a match runs, and its Find always asks
    /// for 1, so this is the attribute <see cref="JoinInProgressAttribute"/>
    /// can waive.
    /// </summary>
    public string MatchStatusAttribute { get; set; } = "MMATTR_MATCH_STATUS";

    /// <summary>
    /// A match advertising this attribute as 1 accepts players while running,
    /// so Find offers it whatever its <see cref="MatchStatusAttribute"/>.
    /// Free mode stays at status 0 with this at 1, and would otherwise never
    /// be found. Empty turns the waiver off.
    /// </summary>
    public string JoinInProgressAttribute { get; set; } = "MMATTR_JOIN_IN_PROGRESS";
}
