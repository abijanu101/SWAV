using System.Net;
using System.Net.Sockets;

namespace SWAV.Core.Network;

/// <summary>
/// Host-side receiver for the sandbox channel. Listens for the one connection <c>SWAV.Runtime</c> makes, then reads
/// its <see cref="SandboxMessage"/> stream. Synchronous: the host-side dynamic logic is a single sequential loop, so
/// a blocking read with a socket receive-timeout <em>is</em> the heartbeat watchdog — if no frame arrives within the
/// window, <see cref="Receive"/> throws <see cref="TimeoutException"/> and the host tears the (unresponsive) VM down.
/// </summary>
public sealed class SandboxChannelListener : IDisposable
{
    private readonly TcpListener _listener;
    private readonly TimeSpan _receiveTimeout;
    private TcpClient? _client;
    private NetworkStream? _stream;

    /// <param name="port">Port to listen on. Pass 0 to bind an ephemeral port (read it back from <see cref="Port"/>).</param>
    /// <param name="receiveTimeout">Watchdog window; defaults to <see cref="SandboxProtocol.HeartbeatTimeout"/>.</param>
    public SandboxChannelListener(int port = SandboxProtocol.DefaultPort, TimeSpan? receiveTimeout = null)
    {
        // Bind all interfaces: the sandbox reaches the host over the NAT adapter, not loopback (see docs/wsb.md).
        _listener = new TcpListener(IPAddress.Any, port);
        _receiveTimeout = receiveTimeout ?? SandboxProtocol.HeartbeatTimeout;
    }

    /// <summary>The actual bound port (meaningful after <see cref="Start"/>, e.g. when port 0 was requested).</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public void Start() => _listener.Start();

    /// <summary>Wait up to <paramref name="acceptTimeout"/> for the runtime to connect. Returns false if none did —
    /// i.e. the sandbox booted but the runtime never called home, which the host treats as a failed launch.</summary>
    public bool AcceptOne(TimeSpan acceptTimeout)
    {
        var micros = (int)Math.Min(acceptTimeout.TotalMicroseconds, int.MaxValue);
        if (!_listener.Server.Poll(micros, SelectMode.SelectRead))
            return false;

        _client = _listener.AcceptTcpClient();
        _stream = _client.GetStream();
        _stream.ReadTimeout = (int)_receiveTimeout.TotalMilliseconds;
        return true;
    }

    /// <summary>
    /// Read the next message, or <c>null</c> if the runtime closed the connection cleanly. Throws
    /// <see cref="TimeoutException"/> when no frame arrives within the watchdog window (the VM has gone silent).
    /// </summary>
    public SandboxMessage? Receive()
    {
        if (_stream is null)
            throw new InvalidOperationException("Call AcceptOne before Receive.");
        try
        {
            return MessageFramer.Read(_stream);
        }
        catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
        {
            throw new TimeoutException("No frame arrived within the heartbeat watchdog window.", ex);
        }
    }

    public void Dispose()
    {
        _stream?.Dispose();
        _client?.Dispose();
        _listener.Stop();
    }
}
