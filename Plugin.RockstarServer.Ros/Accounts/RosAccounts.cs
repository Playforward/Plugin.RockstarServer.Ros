using System.Security.Cryptography;
using System.Text.Json;

namespace Plugin.RockstarServer.Ros.Accounts;

/// <summary>
/// One Rockstar account. A player gets one the first time any platform's
/// sign-in (an NP ticket on PS3, Social Club on PC) names an identity the
/// server has not seen.
/// </summary>
public sealed class RosAccount
{
    /// <summary>Ticket field RockstarAccount/RockstarId (the client parses it with %lld).</summary>
    public long RockstarId { get; set; }

    /// <summary>
    /// Ticket field PlayerAccountId (the client parses it with %d, so it has to
    /// fit an int).
    /// </summary>
    public int PlayerAccountId { get; set; }

    public string Nickname { get; set; } = "";

    public string Email { get; set; } = "";

    /// <summary>
    /// Platform identities that sign in as this account, "&lt;platform&gt;:&lt;id&gt;":
    /// "np:&lt;online id&gt;" for a PSN/RPCN ticket, "sc:&lt;nickname or email&gt;" and
    /// "steam:&lt;steam id&gt;" for PC sign-ins.
    /// </summary>
    public List<string> Identities { get; set; } = [];

    /// <summary>
    /// The ticket's CloudKey, base64. Kept per account rather than per
    /// session: the client may encrypt what it stores in the cloud with it,
    /// so a new key on every sign-in would make old saves unreadable.
    /// </summary>
    public string CloudKey { get; set; } = "";

    public DateTime CreatedUtc { get; set; }

    public DateTime LastSignInUtc { get; set; }

    public override string ToString() => $"{Nickname} (RockstarId {RockstarId})";
}

/// <summary>
/// The account list, kept in &lt;DataDir&gt;/accounts.json and rewritten on every
/// change. Logins are open: any identity that signs in gets an account.
/// </summary>
internal sealed class RosAccounts
{
    private readonly string _path;
    private readonly long _firstRockstarId;
    private readonly object _lock = new();
    private readonly List<RosAccount> _accounts;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public RosAccounts(string dataDir, long firstRockstarId)
    {
        _path = Path.Combine(dataDir, "accounts.json");
        _firstRockstarId = firstRockstarId;
        _accounts = Load(_path);
    }

    public int Count { get { lock (_lock) return _accounts.Count; } }

    private static List<RosAccount> Load(string path)
    {
        if (!File.Exists(path))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<RosAccount>>(File.ReadAllText(path)) ?? [];
        }
        catch (Exception e)
        {
            // Never overwrite a file we could not read.
            throw new InvalidDataException($"[ros] {path} is not a readable account list; fix or move it", e);
        }
    }

    public RosAccount? ByRockstarId(long rockstarId)
    {
        lock (_lock)
            return _accounts.FirstOrDefault(a => a.RockstarId == rockstarId);
    }

    /// <summary>
    /// The account <paramref name="identity"/> signs in as, created (with
    /// <paramref name="nickname"/>) when there is none yet.
    /// </summary>
    public RosAccount SignIn(string identity, string nickname, string email, out bool created)
    {
        lock (_lock)
        {
            var account = _accounts.FirstOrDefault(a => a.Identities.Contains(identity, StringComparer.OrdinalIgnoreCase));
            created = account is null;
            if (account is null)
            {
                long next = _accounts.Count == 0 ? _firstRockstarId : _accounts.Max(a => a.RockstarId) + 1;
                account = new RosAccount
                {
                    RockstarId = next,
                    PlayerAccountId = checked((int)next),
                    Nickname = nickname,
                    Email = email,
                    Identities = [identity],
                    CloudKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                    CreatedUtc = DateTime.UtcNow,
                };
                _accounts.Add(account);
            }
            account.LastSignInUtc = DateTime.UtcNow;
            Save();
            return account;
        }
    }

    private void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(_accounts, JsonOptions));
        File.Move(temp, _path, overwrite: true);
    }
}
