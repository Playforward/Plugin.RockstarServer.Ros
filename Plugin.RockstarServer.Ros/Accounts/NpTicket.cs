using System.Buffers.Binary;
using System.Text;

namespace Plugin.RockstarServer.Ros.Accounts;

/// <summary>
/// The parts of a PSN (or RPCN) NP ticket a ROS sign-in needs: who the
/// player is. A PS3 title sends it as the npTicket field of
/// auth.asmx/CreateTicketNp2.
///
/// An NP ticket is a version word (0x21010000 for 2.1, 0x31000000 for 3.0,
/// 0x41000000 for 4.0), a size word, then sections (type 0x3000 and up) of
/// big-endian fields: u16 type, u16 length, data. Types: 1 u32, 2 u64,
/// 4 string, 7 time (u64 ms), 8 binary. The body holds, in order, serial id,
/// issuer id, issued and expiry time, user id (u64), online id (string),
/// region, domain, service id and status. The signature section is not
/// checked: RPCN signs with its own key, and the server takes the console's
/// word for who it is, like every other open login here.
/// </summary>
internal sealed record NpTicket(uint Version, ulong UserId, string OnlineId, string ServiceId, DateTime? Expires)
{
    private const ushort TypeU32 = 1, TypeU64 = 2, TypeString = 4, TypeTime = 7, TypeBinary = 8;
    private const ushort FirstSectionType = 0x3000;

    /// <summary>Null, with the reason, when <paramref name="data"/> is not a ticket this can read.</summary>
    public static NpTicket? Parse(ReadOnlySpan<byte> data, out string? problem)
    {
        if (data.Length < 12)
        {
            problem = $"{data.Length} bytes is too short for a ticket";
            return null;
        }
        uint version = BinaryPrimitives.ReadUInt32BigEndian(data);
        var fields = new List<(ushort Type, byte[] Value)>();
        Walk(data[8..], fields, depth: 0);

        // The first u64 is the user id and the first string after it the
        // online id, in every ticket version seen.
        int userIndex = fields.FindIndex(f => f.Type == TypeU64 && f.Value.Length == 8);
        if (userIndex < 0)
        {
            problem = $"no user id field (version 0x{version:X8}, {fields.Count} fields)";
            return null;
        }
        int onlineIndex = fields.FindIndex(userIndex + 1, f => f.Type == TypeString);
        if (onlineIndex < 0)
        {
            problem = "no online id field after the user id";
            return null;
        }
        ulong userId = BinaryPrimitives.ReadUInt64BigEndian(fields[userIndex].Value);
        string onlineId = Text(fields[onlineIndex].Value);
        if (onlineId.Length == 0)
        {
            problem = "empty online id";
            return null;
        }
        var service = fields.Skip(onlineIndex + 1).Where(f => f.Type == TypeBinary).Skip(1).FirstOrDefault();
        var times = fields.Take(userIndex).Where(f => f.Type == TypeTime && f.Value.Length == 8).ToList();
        DateTime? expires = times.Count >= 2
            ? DateTime.UnixEpoch.AddMilliseconds(BinaryPrimitives.ReadUInt64BigEndian(times[1].Value))
            : null;
        problem = null;
        return new NpTicket(version, userId, onlineId, service.Value is null ? "" : Text(service.Value), expires);
    }

    private static void Walk(ReadOnlySpan<byte> data, List<(ushort, byte[])> fields, int depth)
    {
        int at = 0;
        while (at + 4 <= data.Length)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(data[at..]);
            ushort length = BinaryPrimitives.ReadUInt16BigEndian(data[(at + 2)..]);
            at += 4;
            if (at + length > data.Length)
                return;
            var value = data.Slice(at, length);
            if (type >= FirstSectionType && depth < 4)
                Walk(value, fields, depth + 1);
            else if (type is TypeU32 or TypeU64 or TypeString or TypeTime or TypeBinary)
                fields.Add((type, value.ToArray()));
            at += length;
        }
    }

    private static string Text(byte[] value) => Encoding.ASCII.GetString(value).TrimEnd('\0').Trim();
}
