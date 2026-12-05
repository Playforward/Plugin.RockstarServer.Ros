using Plugin.RockstarServer.Ros.Services;

namespace Plugin.RockstarServer.Ros.Routes;

/// <summary>
/// Every ROS web-service call. In order, a call is answered by:
///
///   1. a live service: sign-in (auth.asmx/CreateTicket*), GeoLocation, and
///      matchmaking.asmx, whose replies depend on server state;
///   2. a response file, Titles/&lt;Title&gt;/ros/&lt;root&gt;/&lt;service&gt;/&lt;method&gt;.xml
///      (or .json/.bin), dropped in after looking at the call's capture;
///   3. a bare success, for calls in <see cref="RosSettings.AlwaysSucceed"/>;
///   4. otherwise <see cref="RosSettings.MissingResponseStatus"/>, which
///      keeps the client on its own failure path instead of feeding it a
///      guessed body.
/// </summary>
internal static class GameServices
{
    private const string Pattern = "/{rosTitle}/{rosVersion}/{rosRoot}/{rosService}/{rosMethod}?{!args}";

    private static readonly Func<RosCall, byte[]?>[] LiveServices =
    [
        AuthService.TryAnswer,
        GeoLocationService.TryAnswer,
        Matchmaking.MatchmakingService.TryAnswer,
    ];

    [HTTP("POST", Pattern)]
    [HTTP("GET", Pattern)]
    public static bool Call(ServerSender s)
    {
        var call = RosCall.From(s);
        if (call is null)
            return false;

        call.Capture();

        foreach (var service in LiveServices)
        {
            byte[]? live;
            try
            {
                live = service(call);
            }
            catch (Exception e)
            {
                Log.Error(e, "[ros] {Call}: live service failed", call.ToString());
                call.Respond(500, "text/plain", [], "live service threw");
                return true;
            }
            if (live is not null)
            {
                call.Respond(200, RosXml.ContentType, live, "live");
                return true;
            }
        }

        if (call.FindResponse() is { } file)
        {
            call.Respond(200, file.ContentType, file.Body, file.Path);
            return true;
        }

        if (SucceedService.TryAnswer(call) is { } success)
        {
            call.Respond(200, RosXml.ContentType, success, "AlwaysSucceed");
            return true;
        }

        if (MissingResponses.First($"{call.Title?.TitleId}{call}", () => { }))
            Log.Warning("[ros] no response for {Call} yet: put {Method}.xml (or .json/.bin) in {Dir}; answering {Status}",
                call.ToString(), call.Method, call.ResponseDir, RosPlugin.Settings.MissingResponseStatus);
        call.Respond(RosPlugin.Settings.MissingResponseStatus, "text/plain", [], "no response file");
        return true;
    }

    private static readonly LogOnce MissingResponses = new(512);
}
