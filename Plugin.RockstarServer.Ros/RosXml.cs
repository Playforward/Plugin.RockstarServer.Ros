using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Plugin.RockstarServer.Ros;

/// <summary>
/// The ROS reply envelope every .asmx call answers with:
///
///   &lt;Response xmlns:xsi=… xmlns:xsd=… ms="0" xmlns="&lt;Name&gt;Response"&gt;
///     &lt;Status&gt;1&lt;/Status&gt; …content…
///   &lt;/Response&gt;
///
/// and, for a failure, Status 0 with &lt;Error Code="…" CodeEx="…"/&gt;. The
/// namespace is a per-call name ("CreateTicketResponse"); the clients look
/// elements up by local name, but it is kept as the real service sent it.
/// </summary>
internal static class RosXml
{
    private static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";
    private static readonly XNamespace Xsd = "http://www.w3.org/2001/XMLSchema";

    public static byte[] Success(XNamespace ns, params object[] content) => Envelope(ns, 1, content);

    public static byte[] Error(XNamespace ns, string code, string codeEx) =>
        Envelope(ns, 0, new XElement(ns + "Error", new XAttribute("Code", code), new XAttribute("CodeEx", codeEx)));

    public static byte[] Envelope(XNamespace ns, int status, params object[] content)
    {
        var root = new XElement(ns + "Response",
            new XAttribute(XNamespace.Xmlns + "xsi", Xsi),
            new XAttribute(XNamespace.Xmlns + "xsd", Xsd),
            new XAttribute("ms", 0),
            new XElement(ns + "Status", status),
            content);
        using var output = new MemoryStream();
        using (var writer = XmlWriter.Create(output, new XmlWriterSettings { Encoding = new UTF8Encoding(false) }))
            new XDocument(new XDeclaration("1.0", "utf-8", null), root).Save(writer);
        return output.ToArray();
    }

    public const string ContentType = "text/xml; charset=utf-8";
}
