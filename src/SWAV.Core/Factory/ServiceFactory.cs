namespace SWAV.Core.Factory;

/// <summary>Builds services and injects their dependencies from an XML configuration file.</summary>
public sealed class ServiceFactory
{
    public TService Build<TService>(string configPath) where TService : class
        => throw new NotImplementedException();
}
