namespace SWAV.Core.Services;

/// <summary>Establishes and manages the TCP connection between host and sandbox.</summary>
public interface ISandboxCommService : IAsyncDisposable
{
    /// <summary>Host side: wait for the runtime inside the sandbox to connect.</summary>
    Task AcceptAsync(CancellationToken cancellationToken = default);

    /// <summary>Runtime side: connect to the host.</summary>
    Task ConnectAsync(CancellationToken cancellationToken = default);

    Task SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default);

    Task<byte[]> ReceiveAsync(CancellationToken cancellationToken = default);
}
