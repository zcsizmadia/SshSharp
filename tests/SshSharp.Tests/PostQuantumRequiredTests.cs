using SshSharp.Config;
using SshSharp.Protocol;
using SshSharp.Tests.Protocol;

namespace SshSharp.Tests;

/// <summary>
/// <see cref="SshClientOptions.RequirePostQuantum"/> and <see cref="SshConfigConnectOptions.RequirePostQuantum"/> (#521): only the
/// post-quantum hybrids are offered, and a server without one fails the key exchange, before anything is authenticated.
/// </summary>
public sealed class PostQuantumRequiredTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("sshsharp-pq-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    private static SshClientOptions Options(bool requirePostQuantum, SshAlgorithmList? kex = null, bool fipsMode = false) => new()
    {
        UserName = "tester",
        Password = TestSecrets.Password,
        HostKeyVerifier = SshHostKeyVerifier.FromDelegate((_, _) => ValueTask.FromResult(true)),
        RequirePostQuantum = requirePostQuantum,
        KexAlgorithms = kex,
        FipsMode = fipsMode,
    };

    private static KexInitMessage Server(params string[] kex) => new()
    {
        Cookie = new byte[16],
        KexAlgorithms = [.. kex, SshAlgorithms.ExtInfoServer, SshAlgorithms.StrictKexServer],
        ServerHostKeyAlgorithms = [SshAlgorithms.SshEd25519],
        EncryptionClientToServer = ["chacha20-poly1305@openssh.com"],
        EncryptionServerToClient = ["chacha20-poly1305@openssh.com"],
        MacClientToServer = ["hmac-sha2-256-etm@openssh.com"],
        MacServerToClient = ["hmac-sha2-256-etm@openssh.com"],
        CompressionClientToServer = ["none"],
        CompressionServerToClient = ["none"],
    };

    [Test]
    public async Task OnlyTheHybridsAreOffered_InTheirOrder()
    {
        var preferences = AlgorithmPreferences.FromOptions(Options(requirePostQuantum: true));
        await Assert.That(preferences.RequirePostQuantum).IsTrue();
        await Assert.That(preferences.Kex).IsEquivalentTo(SshAlgorithms.DefaultKex.Where(SshAlgorithms.IsPostQuantum).ToArray(),
            TUnit.Assertions.Enums.CollectionOrdering.Matching);
        await Assert.That(preferences.Kex).Contains(SshAlgorithms.Sntrup761X25519Sha512); // managed: on every platform

        var offered = KexInitMessage.ForClient(preferences).KexAlgorithms;
        await Assert.That(offered.Where(k => k is not (SshAlgorithms.ExtInfoClient or SshAlgorithms.StrictKexClient)).All(SshAlgorithms.IsPostQuantum)).IsTrue();

        // Off, nothing changes.
        await Assert.That(AlgorithmPreferences.FromOptions(Options(requirePostQuantum: false)).Kex).IsEquivalentTo(SshAlgorithms.DefaultKex,
            TUnit.Assertions.Enums.CollectionOrdering.Matching);
    }

    [Test]
    public async Task AServerWithoutAHybrid_FailsWithATypedException_ListingWhatItOffered()
    {
        var client = KexInitMessage.ForClient(new AlgorithmPreferences().RequiringPostQuantum());
        var ex = Assert.Throws<SshPostQuantumRequiredException>(() =>
            AlgorithmNegotiator.Negotiate(client, Server(SshAlgorithms.Curve25519Sha256, SshAlgorithms.EcdhNistp256), requirePostQuantum: true));
        await Assert.That(ex.Reason).IsEqualTo(SshFailureReason.KeyExchangeFailed);
        await Assert.That(ex.ServerKeyExchangeAlgorithms).IsEquivalentTo(new[] { SshAlgorithms.Curve25519Sha256, SshAlgorithms.EcdhNistp256 },
            TUnit.Assertions.Enums.CollectionOrdering.Matching);
        await Assert.That(ex.Message).Contains("post-quantum");
        await Assert.That(ex.Message).Contains("curve25519-sha256");

        // A server with one negotiates it; without the requirement, a mismatch stays the plain failure.
        var negotiated = AlgorithmNegotiator.Negotiate(client, Server(SshAlgorithms.Curve25519Sha256, SshAlgorithms.Sntrup761X25519Sha512OpenSsh), true);
        await Assert.That(negotiated.Kex).IsEqualTo(SshAlgorithms.Sntrup761X25519Sha512OpenSsh);
        var plain = Assert.Throws<SshException>(() => AlgorithmNegotiator.Negotiate(client, Server(SshAlgorithms.Curve25519Sha256)));
        await Assert.That(plain).IsNotTypeOf<SshPostQuantumRequiredException>();
    }

    [Test]
    public async Task AListThatLeavesNoHybrid_FailsBeforeTheNetwork_SayingWhy()
    {
        var connected = false;
        var options = Options(requirePostQuantum: true, kex: SshAlgorithmList.Only(SshAlgorithms.Curve25519Sha256));
        var ex = await Assert.ThrowsAsync<ArgumentException>(async () => await SshClient.ConnectAsync("app.example.com", 22, new SshClientOptions
        {
            UserName = options.UserName,
            HostKeyVerifier = options.HostKeyVerifier,
            RequirePostQuantum = true,
            KexAlgorithms = options.KexAlgorithms,
            Proxy = SshProxy.FromConnector((_, _, _) =>
            {
                connected = true;
                throw new InvalidOperationException("not reached");
            }),
        }, Timeout()));
        await Assert.That(ex!.Message).Contains("no post-quantum key exchange algorithm");
        await Assert.That(connected).IsFalse();

        // ssh_config's KexAlgorithms too, naming the directive.
        var config = SshConfig.Parse("Host box\n KexAlgorithms curve25519-sha256\n").Resolve("box");
        var configError = Assert.Throws<SshException>(() => AlgorithmPreferences.FromConfig(config, requirePostQuantum: true));
        await Assert.That(configError.Message).Contains("KexAlgorithms leaves no post-quantum key exchange algorithm");
    }

    [Test]
    public async Task AClassicServer_IsRefusedBeforeAnyCredentialIsSent()
    {
        await using var server = new FakeSessionServer(new FakeServerOptions { Kex = SshAlgorithms.Curve25519Sha256 });
        _ = server.StartAsync();
        var ex = await Assert.ThrowsAsync<SshPostQuantumRequiredException>(async () =>
            await SshClient.ConnectAsync(server.ClientStream, Options(requirePostQuantum: true), leaveOpen: true, Timeout()));
        await Assert.That(ex!.ServerKeyExchangeAlgorithms).Contains(SshAlgorithms.Curve25519Sha256);
        await Assert.That(server.AuthAttempts).IsEmpty();
    }

    [Test]
    [Arguments(SshAlgorithms.Sntrup761X25519Sha512OpenSsh)]
    [Arguments(SshAlgorithms.MlKem768X25519Sha256)]
    public async Task APostQuantumServer_Connects(string kex)
    {
        if (!SshAlgorithms.DefaultKex.Contains(kex))
        {
            Skip.Test("This platform has no ML-KEM (it needs .NET 10 with OpenSSL 3.5+ or a recent Windows).");
            return;
        }

        await using var server = new FakeSessionServer(new FakeServerOptions { Kex = kex });
        _ = server.StartAsync();
        await using var client = await SshClient.ConnectAsync(server.ClientStream, Options(requirePostQuantum: true), leaveOpen: true, Timeout());
        await Assert.That(client.Algorithms.KeyExchange).IsEqualTo(kex);
        await Assert.That(client.Algorithms.IsPostQuantum).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ByConfiguration_EveryProxyJumpHostMustBePostQuantumToo(bool hopIsPostQuantum)
    {
        // The hop is classic or not; the destination, reached through it, is post-quantum.
        await using var hop = new FakeSessionServer(new FakeServerOptions
        {
            Kex = hopIsPostQuantum ? SshAlgorithms.Sntrup761X25519Sha512OpenSsh : SshAlgorithms.Curve25519Sha256,
        })
        {
            AllowNone = true, // a hop never gets the destination's password
        };
        await using var target = new FakeSessionServer(new FakeServerOptions { Kex = SshAlgorithms.Sntrup761X25519Sha512OpenSsh });
        hop.DirectTcpIp = (host, port) =>
        {
            _ = target.StartAsync();
            return host == "target.example.com" ? target.ClientStream : null;
        };

        const string Trusting = " User tester\n StrictHostKeyChecking no\n UserKnownHostsFile none\n GlobalKnownHostsFile none\n";
        var options = new SshConfigConnectOptions
        {
            UseAgent = false,
            Config = SshConfig.Parse($"Host box\n HostName target.example.com\n ProxyJump hop\n{Trusting}Host hop\n HostName hop.example.com\n{Trusting}"),
            ResolveOptions = new SshConfigResolveOptions { LocalUser = "local", HomeDirectory = _dir },
            Password = TestSecrets.Password,
            RequirePostQuantum = true,
            TcpConnector = (_, _, _, _) =>
            {
                _ = hop.StartAsync();
                return ValueTask.FromResult<(Stream, IAsyncDisposable?)>((hop.ClientStream, null));
            },
        };

        if (hopIsPostQuantum)
        {
            await using var client = await SshClient.ConnectAsync("box", options, Timeout());
            await Assert.That(client.Algorithms.IsPostQuantum).IsTrue();
        }
        else
        {
            await Assert.That(async () => await SshClient.ConnectAsync("box", options, Timeout())).Throws<SshPostQuantumRequiredException>();
            await Assert.That(target.AuthAttempts).IsEmpty();
        }
    }
}
