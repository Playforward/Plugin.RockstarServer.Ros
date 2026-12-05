using System.Globalization;
using System.Xml.Linq;

namespace Plugin.RockstarServer.Ros.Services;

/// <summary>
/// GeoLocation.asmx/GetLocationInfoFromIP, as GTA V PS3 1.27's parser
/// (0xd6ff74) reads it:
///
///   &lt;LocInfo RegionCode="1" Longitude="0" Latitude="0" CountryCode="US"/&gt;
///   &lt;RelaysList Count="n"&gt;&lt;S Host="ip:port" IsXblSg="false"/&gt;…&lt;/RelaysList&gt;
///
/// A relay whose IsXblSg is true (an Xbox secure-gateway address) is
/// skipped by the client; the child elements' name is not checked.
/// </summary>
internal static class GeoLocationService
{
    private static readonly XNamespace Ns = "GeoLocationGetLocationInfoFromIPResponse";

    public static byte[]? TryAnswer(RosCall call)
    {
        var settings = RosPlugin.Settings.GeoLocation;
        if (!settings.Enabled
            || !string.Equals(call.Service, "GeoLocation.asmx", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(call.Method, "GetLocationInfoFromIP", StringComparison.OrdinalIgnoreCase))
            return null;
        string F(double v) => v.ToString(CultureInfo.InvariantCulture);
        return RosXml.Success(Ns,
            new XElement(Ns + "LocInfo",
                new XAttribute("RegionCode", settings.RegionCode),
                new XAttribute("Longitude", F(settings.Longitude)),
                new XAttribute("Latitude", F(settings.Latitude)),
                new XAttribute("CountryCode", settings.CountryCode)),
            new XElement(Ns + "RelaysList", new XAttribute("Count", settings.Relays.Count),
                settings.Relays.Select(r => new XElement(Ns + "S", new XAttribute("Host", r), new XAttribute("IsXblSg", "false")))));
    }
}

/// <summary>
/// Calls in <see cref="RosSettings.AlwaysSucceed"/> that have no response
/// file: a bare Status 1. For uploads (telemetry) whose reply the client
/// reads nothing from but the status.
/// </summary>
internal static class SucceedService
{
    public static byte[]? TryAnswer(RosCall call)
    {
        if (!RosPlugin.Settings.AlwaysSucceed.Contains(call.ServiceMethod, StringComparer.OrdinalIgnoreCase))
            return null;
        var service = call.Service.Replace(".asmx", "", StringComparison.OrdinalIgnoreCase);
        return RosXml.Success($"{service}{call.Method}Response");
    }
}
