using System.Text.Json.Serialization;

namespace SWAV.Core.Network;

/// <summary>The kind of a <see cref="SandboxMessage"/>. All messages flow guest → host.</summary>
public enum SandboxMessageType
{
    /// <summary>The runtime has booted, connected, and loaded the sample — analysis is starting.</summary>
    Ready,

    /// <summary>Periodic liveness. Carries no scores: the guest is a pure sensor — it ships artifacts (a scoped Sysmon
    /// log, later a memory dump) via the mapped folder and the host analyses them. The heartbeat only keeps the channel
    /// alive (watchdog) and reports the current <see cref="SandboxMessage.Phase"/>.</summary>
    Heartbeat,

    /// <summary>The runtime hit an error it could not recover from; <see cref="SandboxMessage.Detail"/> says what.</summary>
    Error,

    /// <summary>Analysis finished on the guest. <see cref="SandboxMessage.Artifacts"/> lists the files it produced in the
    /// mapped diag folder for the host to analyse.</summary>
    Done,
}

/// <summary>
/// One framed message on the host↔sandbox channel, sent by <c>SWAV.Runtime</c> (guest) to the host. The guest is a dumb
/// sensor: it reports liveness and, on completion, the artifacts it captured — the host alone runs the analysis tools
/// (Hayabusa, Volatility), scores, and decides the verdict (see docs/wsb.md §Dynamic protocol). There is deliberately
/// no score, "verdict", or "stop" message.
/// </summary>
public sealed record SandboxMessage
{
    [JsonConverter(typeof(JsonStringEnumConverter<SandboxMessageType>))]
    public required SandboxMessageType Type { get; init; }

    /// <summary>Seconds since the sample process launched. Carried on Heartbeat and Done for context.</summary>
    public double? ElapsedSeconds { get; init; }

    /// <summary>What the guest is currently doing (e.g. "running sample", "capturing memory"). Heartbeat only.</summary>
    public string? Phase { get; init; }

    /// <summary>File names (in the mapped diag folder) the guest produced for host-side analysis. Done only.</summary>
    public IReadOnlyList<string>? Artifacts { get; init; }

    /// <summary>Human-readable cause. Error only.</summary>
    public string? Detail { get; init; }

    public static SandboxMessage Ready() => new() { Type = SandboxMessageType.Ready };

    public static SandboxMessage Heartbeat(double elapsedSeconds, string? phase = null) =>
        new() { Type = SandboxMessageType.Heartbeat, ElapsedSeconds = elapsedSeconds, Phase = phase };

    public static SandboxMessage Error(string detail) =>
        new() { Type = SandboxMessageType.Error, Detail = detail };

    public static SandboxMessage Done(double elapsedSeconds, IReadOnlyList<string>? artifacts = null) =>
        new() { Type = SandboxMessageType.Done, ElapsedSeconds = elapsedSeconds, Artifacts = artifacts };
}
