namespace SWAV.Core.Services;

/// <summary>A handle to a running sandbox instance. Disposing it terminates the sandbox.</summary>
public sealed class SandboxSession : IAsyncDisposable
{
    public ValueTask DisposeAsync() => throw new NotImplementedException();
}
