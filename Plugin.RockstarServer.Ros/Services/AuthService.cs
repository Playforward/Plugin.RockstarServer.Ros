using Plugin.RockstarServer.Ros.Accounts;
using System.Buffers.Binary;
using System.Xml.Linq;

namespace Plugin.RockstarServer.Ros.Services;

/// <summary>
/// auth.asmx/CreateTicket*: sign-in. Each platform proves who the player is
/// its own way, and every variant answers with the same CreateTicketResponse:
///
///   CreateTicketNp2           PS3: platformName, npTicket (the PSN/RPCN NP ticket)
///   CreateTicketSc3           PC Social Club: email or nickname, password
///   CreateTicketScSteam2      PC Steam: steamTicket (Steam auth session ticket)
///   CreateTicketScAuthToken   PC: scAuthToken (a Social Club auth token)
///
/// The reply's fields are what GTA V PS3 1.27's parser (0xd6f520) reads:
/// Ticket, SecsUntilExpiration, Region, PlayerAccountId, Privileges, Privs,
/// Services, SslServices, DisabledSecurityFlags, RockstarAccount, SessionId,
/// SessionKey, SessionTicket, CloudKey. PosixTime and PublicIp are added as
/// a real ticket carries them (PC, FiveM's SCUIStub.cpp). Logins are open:
/// the server takes the platform's word for who the player is.
/// </summary>
internal static class AuthService
{
    private const string Service = "auth.asmx";
    private static readonly XNamespace Ns = "CreateTicketResponse";

    public static byte[]? TryAnswer(RosCall call)
    {
        if (!RosPlugin.Settings.Auth.Enabled || !string.Equals(call.Service, Service, StringComparison.OrdinalIgnoreCase))
            return null;
        Identity? identity;
        string? problem;
        switch (call.Method.ToLowerInvariant())
        {
            case "createticketnp2":
            case "createticketnp":
                identity = FromNpTicket(call, out problem);
                break;
            case "createticketsc3":
            case "createticketsc2":
                identity = FromSocialClub(call, out problem);
                break;
            case "createticketscsteam2":
            case "createticketscsteam":
                identity = FromSteam(call, out problem);
                break;
            case "createticketscauthtoken":
                identity = FromAuthToken(call, out problem);
                break;
            default:
                return null;
        }
        if (identity is null)
        {
            Log.Warning("[ros] {Call}: sign-in refused: {Problem}", call.ToString(), problem);
            return RosXml.Error(Ns, "AuthenticationFailed", problem ?? "Unknown");
        }

        var settings = RosPlugin.Settings.Auth;
        var account = RosPlugin.Accounts.SignIn(identity.Key, identity.Nickname, identity.Email, out bool created);
        var session = RosPlugin.Sessions.Create(account, call.RosTitle, identity.Platform,
            TimeSpan.FromSeconds(settings.TicketLifetimeSeconds));
        Log.Information("[ros] {Identity} signed in as {Account}{New} on {Title}; {Count} live session(s)",
            identity.Key, account, created ? " (new account)" : "", call.RosTitle, RosPlugin.Sessions.Count);
        return Ticket(call, account, session);
    }

    private sealed record Identity(string Platform, string Key, string Nickname, string Email);

    private static Identity? FromNpTicket(RosCall call, out string? problem)
    {
        var field = call.Field("npTicket") ?? call.Field("ticket");
        if (string.IsNullOrEmpty(field))
        {
            problem = "no npTicket field";
            return null;
        }
        var bytes = DecodeBlob(field);
        var ticket = NpTicket.Parse(bytes, out problem);
        if (ticket is null)
            return null;
        Log.Information("[ros]   NP ticket 0x{Version:X8}: online id {OnlineId}, user id {UserId}, service {Service}, platformName {Platform}",
            ticket.Version, ticket.OnlineId, ticket.UserId, ticket.ServiceId, call.Field("platformName") ?? "?");
        return new Identity("np", $"np:{ticket.OnlineId}", ticket.OnlineId, "");
    }

    private static Identity? FromSocialClub(RosCall call, out string? problem)
    {
        var email = call.Field("email") ?? "";
        var nickname = call.Field("nickname") ?? "";
        var name = nickname.Length > 0 ? nickname : email.Split('@')[0];
        if (name.Length == 0)
        {
            problem = "neither email nor nickname given";
            return null;
        }
        problem = null;
        return new Identity("sc", $"sc:{(email.Length > 0 ? email : nickname).ToLowerInvariant()}", name, email);
    }

    /// <summary>
    /// A Steam auth session ticket starts with a u32 length (20), an 8-byte
    /// GC token and the 64-bit SteamID, all little-endian.
    /// </summary>
    private static Identity? FromSteam(RosCall call, out string? problem)
    {
        var field = call.Field("steamTicket") ?? call.Field("ticket");
        if (string.IsNullOrEmpty(field))
        {
            problem = "no steamTicket field";
            return null;
        }
        var bytes = DecodeBlob(field);
        if (bytes.Length < 20 || BinaryPrimitives.ReadUInt32LittleEndian(bytes) != 20)
        {
            problem = $"steamTicket ({bytes.Length} bytes) is not a Steam auth session ticket";
            return null;
        }
        ulong steamId = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(12));
        problem = null;
        var nickname = call.Field("nickname") ?? $"steam{steamId % 100000000}";
        return new Identity("steam", $"steam:{steamId}", nickname, "");
    }

    private static Identity? FromAuthToken(RosCall call, out string? problem)
    {
        var token = call.Field("scAuthToken") ?? call.Field("authToken") ?? "";
        if (token.Length == 0)
        {
            problem = "no scAuthToken field";
            return null;
        }
        problem = null;
        // This server issues no auth tokens of its own yet, so the token itself
        // is the identity: the same token signs in as the same account.
        var key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)))[..16];
        return new Identity("sc", $"sctoken:{key}", call.Field("nickname") ?? $"sc{key[..8]}", "");
    }

    /// <summary>A binary form field: base64 (as the clients send it), or the raw characters.</summary>
    private static byte[] DecodeBlob(string field)
    {
        try { return Convert.FromBase64String(field.Trim()); }
        catch (FormatException) { return System.Text.Encoding.Latin1.GetBytes(field); }
    }

    private static byte[] Ticket(RosCall call, RosAccount account, RosSession session)
    {
        var settings = RosPlugin.Settings.Auth;
        var privileges = settings.Privileges.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return RosXml.Success(Ns,
            new XElement(Ns + "Ticket", session.Ticket),
            new XElement(Ns + "PosixTime", DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
            new XElement(Ns + "SecsUntilExpiration", settings.TicketLifetimeSeconds),
            new XElement(Ns + "Region", settings.Region),
            new XElement(Ns + "PlayerAccountId", account.PlayerAccountId),
            new XElement(Ns + "PublicIp", call.Sender.Session?.Socket?.RemoteEndPoint?.ToString()?.Split(':')[0] ?? ""),
            new XElement(Ns + "SessionId", session.SessionId),
            new XElement(Ns + "SessionKey", Convert.ToBase64String(session.SessionKey)),
            new XElement(Ns + "SessionTicket", session.SessionTicket),
            new XElement(Ns + "CloudKey", account.CloudKey),
            new XElement(Ns + "Services", new XAttribute("Count", settings.ServiceHosts.Count),
                settings.ServiceHosts.Select(kv => new XElement(Ns + "S", new XAttribute("ep", kv.Key), new XAttribute("h", kv.Value)))),
            new XElement(Ns + "SslServices", settings.SslServices.Select(s => new XElement(Ns + "S", s))),
            new XElement(Ns + "DisabledSecurityFlags", settings.DisabledSecurityFlags),
            new XElement(Ns + "RockstarAccount",
                new XElement(Ns + "RockstarId", account.RockstarId),
                new XElement(Ns + "Age", settings.Age),
                new XElement(Ns + "AvatarUrl", settings.AvatarUrl),
                new XElement(Ns + "CountryCode", settings.CountryCode),
                new XElement(Ns + "Email", account.Email),
                new XElement(Ns + "LanguageCode", settings.LanguageCode),
                new XElement(Ns + "Nickname", account.Nickname)),
            new XElement(Ns + "Privileges", string.Join(",", privileges)),
            new XElement(Ns + "Privs", privileges.Select(p => new XElement(Ns + "p",
                new XAttribute("id", p), new XAttribute("g", "True")))));
    }
}
