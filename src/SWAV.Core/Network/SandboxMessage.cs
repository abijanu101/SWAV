using System.Text.Json.Serialization;

namespace SWAV.Core.Network;

/// <summary>The kind of a <see cref="SandboxMessage"/>. All messages flow guest → host.</summary>
public enum SandboxMessageType
{
    /// <summary>The runtime has booted, connected, and loaded the sample — analysis is starting.</summary>
    Ready,

    /// <summary>Periodic liveness, piggybacking the detectors' current suspicion scores. The <em>only</em>
    /// telemetry channel: the host turns these raw scores into a verdict, the guest never does.</summary>
    Heartbeat,

    /// <summary>The runtime hit an error it could not recover from; <see cref="SandboxMessage.Detail"/> says what.</summary>
    Error,

    /// <summary>Analysis finished on the guest's own terms (the sample exited, or the max run duration elapsed).</summary>
    Done,
}

/// <summary>
/// One framed message on the host↔sandbox channel, sent by <c>SWAV.Runtime</c> (guest) to the host. The guest is a
/// dumb sensor: it reports liveness and the detectors' current scores, and the host alone decides the verdict and
/// when to stop (see docs/wsb.md §Dynamic protocol). Only four kinds exist — there is deliberately no "verdict" or
/// "stop" message: verdicts and stopping are the host's responsibility.
/// </summary>
public sealed record SandboxMessage
{
    [JsonConverter(typeof(JsonStringEnumConverter<SandboxMessageType>))]
    public required SandboxMessageType Type { get; init; }

    /// <summary>Behavior detector's latest suspicion (0..1), or null before its first measurement. Heartbeat only.</summary>
    public double? BehaviorScore { get; init; }

    /// <summary>Memory detector's latest suspicion (0..1), or null before its first measurement. Heartbeat only.</summary>
    public double? MemoryScore { get; init; }

    /// <summary>Seconds since the sample process launched. Carried on Heartbeat and Done for context.</summary>
    public double? ElapsedSeconds { get; init; }

    /// <summary>Human-readable cause. Error only.</summary>
    public string? Detail { get; init; }

    public static SandboxMessage Ready() => new() { Type = SandboxMessageType.Ready };

    public static SandboxMessage Heartbeat(double? behaviorScore, double? memoryScore, double elapsedSeconds) =>
        new()
        {
            Type = SandboxMessageType.Heartbeat,
            BehaviorScore = behaviorScore,
            MemoryScore = memoryScore,
            ElapsedSeconds = elapsedSeconds,
        };

    public static SandboxMessage Error(string detail) =>
        new() { Type = SandboxMessageType.Error, Detail = detail };

    public static SandboxMessage Done(double elapsedSeconds) =>
        new() { Type = SandboxMessageType.Done, ElapsedSeconds = elapsedSeconds };
}
