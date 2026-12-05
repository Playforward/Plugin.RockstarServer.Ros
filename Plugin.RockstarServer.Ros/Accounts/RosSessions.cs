using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Plugin.RockstarServer.Ros.Accounts;

/// <summary>
/// A signed-in client: what one CreateTicket* reply handed out. Later calls
/// name it with the ros-SessionTicket header (or Scs-Ticket on cloud
/// requests) and the "ticket" form field.
/// </summary>
internal sealed class RosSession
{
    public required RosAccount Account { get; init; }

    /// <summary>The ROS title name the ticket was issued for ("gta5").</summary>
    public required string RosTitle { get; init; }

    /// <summary>The platform the sign-in came from ("np", "sc", "steam").</summary>
    public required string Platform { get; init; }

    /// <summary>Ticket field Ticket: sent back as the "ticket" form field.</summary>
    public required string Ticket { get; init; }

    /// <summary>Ticket field SessionTicket: sent back as ros-SessionTicket.</summary>
    public required string SessionTicket { get; init; }

    /// <summary>Ticket field SessionKey (raw): mixed into the body crypto and the header HMACs.</summary>
    public required byte[] SessionKey { get; init; }

    public required long SessionId { get; init; }

    public required DateTime ExpiresUtc { get; init; }

    public bool Expired => DateTime.UtcNow >= ExpiresUtc;
}

/// <summary>
/// Live sessions, in memory. A client whose session is gone (server
/// restart, expiry) is answered without a session key, fails its next call,
/// and signs in again.
/// </summary>
internal sealed class RosSessions
{
    private readonly ConcurrentDictionary<string, RosSession> _bySessionTicket = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RosSession> _byTicket = new(StringComparer.Ordinal);

    /// <summary>Session key length the client expects: it xors 16 bytes of key material with it.</summary>
    public const int SessionKeyLength = 16;

    public RosSession Create(RosAccount account, string rosTitle, string platform, TimeSpan lifetime)
    {
        Sweep();
        var session = new RosSession
        {
            Account = account,
            RosTitle = rosTitle,
            Platform = platform,
            Ticket = Token(64),
            SessionTicket = Token(64),
            SessionKey = RandomNumberGenerator.GetBytes(SessionKeyLength),
            SessionId = RandomNumberGenerator.GetInt32(1, int.MaxValue),
            ExpiresUtc = DateTime.UtcNow + lifetime,
        };
        _bySessionTicket[session.SessionTicket] = session;
        _byTicket[session.Ticket] = session;
        return session;
    }

    public RosSession? BySessionTicket(string? sessionTicket) => Live(sessionTicket, _bySessionTicket);

    public RosSession? ByTicket(string? ticket) => Live(ticket, _byTicket);

    public int Count => _bySessionTicket.Count;

    private RosSession? Live(string? key, ConcurrentDictionary<string, RosSession> index)
    {
        if (string.IsNullOrEmpty(key) || !index.TryGetValue(key, out var session))
            return null;
        if (!session.Expired)
            return session;
        Remove(session);
        return null;
    }

    private void Sweep()
    {
        foreach (var session in _bySessionTicket.Values.Where(s => s.Expired))
            Remove(session);
    }

    private void Remove(RosSession session)
    {
        _bySessionTicket.TryRemove(session.SessionTicket, out _);
        _byTicket.TryRemove(session.Ticket, out _);
    }

    /// <summary>A random token: base64 of <paramref name="bytes"/> random bytes.</summary>
    private static string Token(int bytes) => Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes));
}
