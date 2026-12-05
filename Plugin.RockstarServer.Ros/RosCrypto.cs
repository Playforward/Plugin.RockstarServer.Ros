using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Plugin.RockstarServer.Ros;

/// <summary>
/// A stateful RC4 keystream (the same construction as the Quazal plugin's
/// Rc4Stream; plugins do not share code outside ServerShared).
/// </summary>
internal sealed class Rc4Stream
{
    private readonly byte[] _s = new byte[256];
    private int _i;
    private int _j;

    public Rc4Stream(ReadOnlySpan<byte> key)
    {
        for (int n = 0; n < 256; n++)
            _s[n] = (byte)n;
        for (int n = 0, k = 0; n < 256; n++)
        {
            k = (k + _s[n] + key[n % key.Length]) & 0xFF;
            (_s[n], _s[k]) = (_s[k], _s[n]);
        }
    }

    public byte[] Process(ReadOnlySpan<byte> data)
    {
        byte[] output = new byte[data.Length];
        for (int n = 0; n < data.Length; n++)
        {
            _i = (_i + 1) & 0xFF;
            _j = (_j + _s[_i]) & 0xFF;
            (_s[_i], _s[_j]) = (_s[_j], _s[_i]);
            output[n] = (byte)(data[n] ^ _s[(_s[_i] + _s[_j]) & 0xFF]);
        }
        return output;
    }
}

/// <summary>
/// The ros-SecurityFlags bits, as GTA V (PS3 1.27) and GTA IV (PC 1.2.0.59)
/// read them. The client sends its effective flags (requested minus the
/// ticket's DisabledSecurityFlags) in the header; the reply must follow them.
/// See docs/PROTOCOL.md, "Security flags".
/// </summary>
[Flags]
internal enum RosSecurityFlags
{
    None = 0,
    /// <summary>ros-Challenge: 8 random bytes, base64. Mixed into the reply's block hashes and header HMAC.</summary>
    Challenge = 0x01,
    /// <summary>A 2xx (or 404) reply without ros-HeadersHmac is refused.</summary>
    RequireResponseHmac = 0x02,
    /// <summary>Block hashes are HMAC-SHA1 keyed with the message key instead of plain SHA-1.</summary>
    BlockHmac = 0x04,
    /// <summary>The reply's HTTP status (4 bytes, big-endian) is part of its header HMAC.</summary>
    StatusInHmac = 0x20,
    /// <summary>The request carries ros-HeadersHmac; the reply's header HMAC covers it.</summary>
    RequestHmac = 0x40,
    /// <summary>A 0x00 byte follows each field fed to a header HMAC.</summary>
    Separators = 0x80,
}

/// <summary>
/// Everything about one request that the body crypto and the header HMACs
/// depend on, besides the title's platform key.
/// </summary>
internal sealed record RosSecurityContext(
    RosSecurityFlags Flags,
    byte[] Challenge,
    byte[] RequestHmac,
    byte[]? SessionKey)
{
    public static readonly RosSecurityContext Plain = new(RosSecurityFlags.None, [], [], null);
}

/// <summary>
/// ROS body crypto and header HMACs, keyed by the title's platform key (the
/// 88-character base64 string the game decodes into 65 bytes: GTA IV at
/// 0xF6ED38 in GTAIV.exe 1.2.0.59, GTA V PS3 1.27 at 0x188FDC0 in
/// EBOOT.elf). Layout and the client code each step follows are in
/// docs/PROTOCOL.md, "Body crypto".
///
/// Platform key K (65 bytes): K[0] is a version byte, K[1..33] an RC4 key,
/// and K[33..49] / K[49..65] the xor key and hash key, each encrypted with a
/// fresh RC4 stream under that RC4 key.
///
/// Message key: the first 16 bytes on the wire are M ^ xorKey ^ S, where M is
/// the RC4 key of the body and S is the session key (cycled), present once
/// the client holds a ticket (GTA V PS3 0xd6c0ec; GTA IV with mp_gate's
/// ignore_session_key leaves S out).
/// </summary>
internal sealed class RosCrypto
{
    private const int PlatformKeyLength = 65;
    private const int Rc4KeyOffset = 1;
    private const int Rc4KeyLength = 32;
    private const int WrappedKeyLength = 16;
    private const int XorKeyOffset = Rc4KeyOffset + Rc4KeyLength;
    private const int HashKeyOffset = XorKeyOffset + WrappedKeyLength;

    /// <summary>Length of the per-message key at the start of a body.</summary>
    public const int MessageKeyLength = 16;
    private const int TrailerLength = 20;   // SHA-1

    /// <summary>
    /// Block size the client insists on: GTA V PS3 0xd6c27c and GTA IV
    /// 0x6FF2D7 reject a response whose size field is anything but 0x400.
    /// </summary>
    private const int ResponseBlockSize = 0x400;

    private readonly byte[] _xorKey;
    private readonly byte[] _hashKey;

    private RosCrypto(byte[] xorKey, byte[] hashKey)
    {
        _xorKey = xorKey;
        _hashKey = hashKey;
    }

    /// <summary>Null, with the reason, if <paramref name="base64"/> is not a platform key.</summary>
    public static RosCrypto? FromPlatformKey(string base64, out string? problem)
    {
        byte[] key;
        try { key = Convert.FromBase64String(base64.Trim()); }
        catch (FormatException) { problem = "not base64"; return null; }
        if (key.Length != PlatformKeyLength)
        {
            problem = $"decodes to {key.Length} bytes, expected {PlatformKeyLength}";
            return null;
        }
        var rc4Key = key.AsSpan(Rc4KeyOffset, Rc4KeyLength);
        problem = null;
        return new RosCrypto(
            new Rc4Stream(rc4Key).Process(key.AsSpan(XorKeyOffset, WrappedKeyLength)),
            new Rc4Stream(rc4Key).Process(key.AsSpan(HashKeyOffset, WrappedKeyLength)));
    }

    /// <summary>xorKey, with the session key (cycled) mixed in when there is one.</summary>
    private byte[] SessionXor(byte[]? sessionKey)
    {
        var key = (byte[])_xorKey.Clone();
        if (sessionKey is { Length: > 0 })
            for (int i = 0; i < key.Length; i++)
                key[i] ^= sessionKey[i % sessionKey.Length];
        return key;
    }

    /// <summary>
    /// Which trailer construction a request body matched, for the log and the
    /// capture: the client's request-side writer has not been traced for
    /// every flag combination, so all the plausible ones are tried.
    /// </summary>
    public enum TrailerKind { Invalid, Sha1, Sha1Challenge, HmacMessageKey, HmacMessageKeyChallenge }

    public readonly record struct Decrypted(TrailerKind Trailer, byte[] Payload)
    {
        public bool TrailerValid => Trailer != TrailerKind.Invalid;
    }

    /// <summary>
    /// Decrypts a whole request body (chunked framing already removed). Null
    /// if it is too short to hold a key and a trailer. A bad trailer is
    /// reported, not refused, so a mismatch can still be looked at.
    /// </summary>
    public Decrypted? DecryptRequest(ReadOnlySpan<byte> body, RosSecurityContext security)
    {
        if (body.Length < MessageKeyLength + TrailerLength)
            return null;
        var signed = body[..^TrailerLength];
        var trailer = body[^TrailerLength..];

        var xor = SessionXor(security.SessionKey);
        var messageKey = new byte[MessageKeyLength];
        for (int i = 0; i < MessageKeyLength; i++)
            messageKey[i] = (byte)(body[i] ^ xor[i]);
        var payload = new Rc4Stream(messageKey).Process(signed[MessageKeyLength..]);

        var kind = TrailerKind.Invalid;
        if (Hash(null, signed, []).AsSpan().SequenceEqual(trailer)) kind = TrailerKind.Sha1;
        else if (Hash(null, signed, security.Challenge).AsSpan().SequenceEqual(trailer)) kind = TrailerKind.Sha1Challenge;
        else if (Hash(messageKey, signed, []).AsSpan().SequenceEqual(trailer)) kind = TrailerKind.HmacMessageKey;
        else if (Hash(messageKey, signed, security.Challenge).AsSpan().SequenceEqual(trailer)) kind = TrailerKind.HmacMessageKeyChallenge;
        return new Decrypted(kind, payload);
    }

    /// <summary>
    /// Encrypts a 2xx response body the way GTA V PS3's reader (0xd6c0ec)
    /// takes it apart:
    ///
    ///   wire[0..16]                      M ^ xorKey ^ S, M random
    ///   RC4_M(big-endian uint32 0x400)
    ///   per block of up to 0x400 bytes:  RC4_M(block) | H(ciphertext)
    ///
    /// One RC4 stream keyed with M runs through the size field and every
    /// block. H is SHA-1, or HMAC-SHA1 keyed with M under flag 0x04, over the
    /// block's ciphertext, then the 8 challenge bytes under flag 0x01, then
    /// the hash key.
    /// </summary>
    public byte[] EncryptResponse(ReadOnlySpan<byte> payload, RosSecurityContext security)
    {
        var messageKey = new byte[MessageKeyLength];
        RandomNumberGenerator.Fill(messageKey);
        var rc4 = new Rc4Stream(messageKey);
        var xor = SessionXor(security.SessionKey);
        bool hmac = security.Flags.HasFlag(RosSecurityFlags.BlockHmac);
        var challenge = security.Flags.HasFlag(RosSecurityFlags.Challenge) ? security.Challenge : [];

        int blocks = (payload.Length + ResponseBlockSize - 1) / ResponseBlockSize;
        using var output = new MemoryStream(MessageKeyLength + 4 + payload.Length + blocks * TrailerLength);
        for (int i = 0; i < MessageKeyLength; i++)
            output.WriteByte((byte)(messageKey[i] ^ xor[i]));

        Span<byte> blockSize = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(blockSize, ResponseBlockSize);
        output.Write(rc4.Process(blockSize));

        for (int done = 0; done < payload.Length; done += ResponseBlockSize)
        {
            var block = rc4.Process(payload.Slice(done, Math.Min(ResponseBlockSize, payload.Length - done)));
            output.Write(block);
            output.Write(Hash(hmac ? messageKey : null, block, challenge));
        }
        return output.ToArray();
    }

    /// <summary>
    /// The ros-HeadersHmac a reply must carry (GTA V PS3 0xd6c9f4): HMAC-SHA1
    /// keyed with xorKey ^ S over the reply's Location, ros-ContentSignature
    /// and ros-ContentHash header values (an absent one adds nothing), the
    /// status (flag 0x20), the challenge (0x01), the request's own HMAC
    /// (0x40), each followed by 0x00 under flag 0x80, then the hash key.
    /// </summary>
    public byte[] ResponseHeadersHmac(RosSecurityContext security, int status,
        string? location = null, string? contentSignature = null, string? contentHash = null)
    {
        var flags = security.Flags;
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, SessionXor(security.SessionKey));
        foreach (var header in new[] { location, contentSignature, contentHash })
        {
            if (!string.IsNullOrEmpty(header))
                mac.AppendData(Encoding.ASCII.GetBytes(header));
            Separator(mac, flags);
        }
        if (flags.HasFlag(RosSecurityFlags.StatusInHmac))
        {
            Span<byte> code = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(code, status);
            mac.AppendData(code);
            Separator(mac, flags);
        }
        if (flags.HasFlag(RosSecurityFlags.Challenge))
        {
            mac.AppendData(security.Challenge);
            Separator(mac, flags);
        }
        if (flags.HasFlag(RosSecurityFlags.RequestHmac))
        {
            mac.AppendData(security.RequestHmac);
            Separator(mac, flags);
        }
        mac.AppendData(_hashKey);
        return mac.GetHashAndReset();
    }

    /// <summary>
    /// The ros-HeadersHmac a request should carry (GTA V PS3 0xd6c564), to
    /// check one: HMAC-SHA1 keyed with xorKey ^ S over the method, the URL
    /// path, the flags as decimal text, the session ticket (when signed in)
    /// and the challenge as base64 (flag 0x01), each slot followed by 0x00
    /// under flag 0x80, then the hash key.
    /// </summary>
    public byte[] RequestHeadersHmac(RosSecurityContext security, string method, string path,
        string flagsText, string? sessionTicket, string? challengeText)
    {
        var flags = security.Flags;
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, SessionXor(security.SessionKey));
        mac.AppendData(Encoding.ASCII.GetBytes(method));
        Separator(mac, flags);
        mac.AppendData(Encoding.ASCII.GetBytes(path));
        Separator(mac, flags);
        mac.AppendData(Encoding.ASCII.GetBytes(flagsText));
        Separator(mac, flags);
        // The ticket and challenge slots are always closed with a separator,
        // whether or not they hold anything.
        if (sessionTicket is not null)
            mac.AppendData(Encoding.ASCII.GetBytes(sessionTicket));
        Separator(mac, flags);
        if (flags.HasFlag(RosSecurityFlags.Challenge) && challengeText is not null)
            mac.AppendData(Encoding.ASCII.GetBytes(challengeText));
        Separator(mac, flags);
        mac.AppendData(_hashKey);
        return mac.GetHashAndReset();
    }

    private static void Separator(IncrementalHash mac, RosSecurityFlags flags)
    {
        if (flags.HasFlag(RosSecurityFlags.Separators))
            mac.AppendData([0]);
    }

    /// <summary>SHA-1, or HMAC-SHA1 under <paramref name="hmacKey"/>, of data || extra || hashKey.</summary>
    private byte[] Hash(byte[]? hmacKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> extra)
    {
        using var hash = hmacKey is null
            ? IncrementalHash.CreateHash(HashAlgorithmName.SHA1)
            : IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, hmacKey);
        hash.AppendData(data);
        hash.AppendData(extra);
        hash.AppendData(_hashKey);
        return hash.GetHashAndReset();
    }
}
