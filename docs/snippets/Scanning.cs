using System.Text.Json;
using System.Text.Json.Serialization;
using SshSharp;

namespace SshSharp.Docs.Snippets;

/// <summary>docs/how-to/scan-servers.md.</summary>
internal static partial class Scanning
{
    public static async Task ScanAsync(CancellationToken cancellationToken)
    {
        // <scan-server>
        var scan = await SshClient.ScanServerAsync("server.example.com", cancellationToken: cancellationToken);

        Console.WriteLine(scan.ServerIdentification);                            // SSH-2.0-OpenSSH_10.7
        Console.WriteLine(string.Join(", ", scan.Offered.KeyExchange));          // everything the server offers
        Console.WriteLine(scan.Negotiated?.KeyExchange ?? "nothing in common");  // what SshSharp would use
        Console.WriteLine($"{scan.HostKey?.KeyType} {scan.HostKey?.Fingerprint}");
        // </scan-server>
    }

    public static async Task FindWithoutPostQuantumAsync(IReadOnlyList<string> hosts, CancellationToken cancellationToken)
    {
        // <scan-post-quantum>
        // The servers that have no post-quantum key exchange, 16 at a time.
        await Parallel.ForEachAsync(hosts, new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = cancellationToken }, async (host, ct) =>
        {
            try
            {
                var scan = await SshClient.ScanServerAsync(host, cancellationToken: ct);
                if (!scan.Offered.HasPostQuantumKeyExchange)
                {
                    Console.WriteLine($"{host}: {scan.ServerIdentification} offers only {string.Join(", ", scan.Offered.KeyExchange)}");
                }
            }
            catch (SshException ex)
            {
                Console.WriteLine($"{host}: not scanned ({ex.Reason})");   // unreachable, or no answer in 5 seconds
            }
        });
        // </scan-post-quantum>
    }

    public static async Task ScanBehindJumpHostAsync(SshClient bastion, CancellationToken cancellationToken)
    {
        // <scan-server-jump>
        var scan = await SshClient.ScanServerAsync(
            ct => new ValueTask<Stream>(bastion.OpenTcpTunnelAsync("app1.internal", 22, ct)), cancellationToken: cancellationToken);
        // </scan-server-jump>
        _ = scan;
    }

    public static string ToJson(string host, SshServerScan scan)
    {
        // <scan-json>
        // Your own record keeps the file's format yours; the source-generated serializer also works with Native AOT.
        var entry = new InventoryEntry(host, scan.ServerIdentification, scan.Offered.KeyExchange, scan.Offered.HostKeys,
            scan.Offered.EncryptionServerToClient, scan.Negotiated?.KeyExchange, scan.HostKey?.Fingerprint);
        return JsonSerializer.Serialize(entry, InventoryJson.Default.InventoryEntry);
        // </scan-json>
    }

    // <scan-json-types>
    internal sealed record InventoryEntry(string Host, string Server, IReadOnlyList<string> KeyExchange, IReadOnlyList<string> HostKeys,
        IReadOnlyList<string> Ciphers, string? NegotiatedKeyExchange, string? HostKeyFingerprint);

    [JsonSerializable(typeof(InventoryEntry))]
    internal sealed partial class InventoryJson : JsonSerializerContext;
    // </scan-json-types>
}
