using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SWAV.Core.Network;

/// <summary>
/// Finds the default IPv4 gateway. The runtime uses this to reach the host: under Windows Sandbox NAT the guest's
/// default gateway <em>is</em> the host, and the NAT subnet is assigned dynamically, so discovering the gateway at
/// runtime is more robust than any fixed/config address (see docs/wsb.md).
/// </summary>
public static class GatewayLocator
{
    /// <summary>The default IPv4 gateway as a string, or null if none can be found.</summary>
    public static string? FindDefaultGateway()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(ni => ni.OperationalStatus == OperationalStatus.Up
                      && ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(ni => ni.GetIPProperties().GatewayAddresses)
            .Select(g => g.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
            .Select(a => a.ToString())
            .FirstOrDefault();
    }
}
