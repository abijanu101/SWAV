namespace SWAV.Core.Services;

public sealed class SandboxCommService(string hostAddress, int port) : ISandboxCommService
{
    private readonly string _hostAddress = hostAddress;
    private readonly int _port = port;

    public Task AcceptAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();

    public Task ConnectAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();

    public Task SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
        => throw new NotImplementedException();

    public Task<byte[]> ReceiveAsync(CancellationToken cancellationToken = default)
        => throw new NotImplementedException();

    public ValueTask DisposeAsync()
        => throw new NotImplementedException();
}
