using System.Net.Sockets;

namespace SWAV.Core.Network;

/// <summary>
/// TCP implementation of the guest channel. <c>SWAV.Runtime</c> constructs it with the host address — which is the
/// guest's own default gateway, since Windows Sandbox NAT puts the host there (see docs/wsb.md) — and the agreed
/// port, then calls <see cref="Connect"/> once and <see cref="Send"/> per message.
/// </summary>
public sealed class TcpSandboxChannel(string hostAddress, int port) : ISandboxChannel
{
    private TcpClient? _client;
    private NetworkStream? _stream;

    public void Connect()
    {
        _client = new TcpClient();
        _client.Connect(hostAddress, port);
        _stream = _client.GetStream();
    }

    public void Send(SandboxMessage message)
    {
        if (_stream is null)
            throw new InvalidOperationException("Call Connect before Send.");
        MessageFramer.Write(_stream, message);
    }

    public void Dispose()
    {
        _stream?.Dispose();
        _client?.Dispose();
    }
}
