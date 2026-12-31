using SshSharp.Config;
using SshSharp.Protocol;
using SshSharp.Tests.Protocol;

namespace SshSharp.Tests;

/// <summary>
/// The host key algorithms a client asks for first (#549): as in ssh's <c>order_hostkeyalgs</c>, those of the keys already trusted for the
/// host, so a server with several host keys presents one the client can check.
/// </summary>
public sealed class HostKeyOrderTests : IDisposable
{
    private const string Host = "server.example.com";
    private const string Ed25519Cert = "ssh-ed25519-cert-v01@openssh.com";

    private static readonly FakeHostKey Ed25519Key = FakeHostKey.Ed25519();
    private static readonly FakeHostKey EcdsaKey = FakeHostKey.Ecdsa(256);
    private static readonly FakeHostKey RsaKey = FakeHostKey.Rsa(2048);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sshsharp-order-" + Guid.NewGuid().ToString("N"));

    public HostKeyOrderTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    private string KnownHosts => Path.Combine(_dir, "known_hosts");

    private static string Line(FakeHostKey key, string host = Host, string marker = "") => $"{marker}{host} {key.KeyType} {Convert.ToBase64String(key.Blob)}\n";

    private static async Task<string> PresentedAsync(SshHostKeyVerifier verifier, SshAlgorithmList? algorithms = null)
    {
        await using var server = new FakeSessionServer(new FakeServerOptions { HostKey = Ed25519Key, ExtraHostKeys = [EcdsaKey, RsaKey] });
        _ = server.StartAsync();
        await using var client = await SshClient.ConnectAsync(server.ClientStream, new SshClientOptions
        {
            UserName = "tester",
            Password = TestSecrets.Password,
            HostKeyAlias = Host,
            HostKeyVerifier = verifier,
            HostKeyAlgorithms = algorithms,
        }, leaveOpen: true, Timeout());
        return client.HostKey.KeyType;
    }

    private KnownHostsVerifier Verifier(StrictHostKeyChecking policy) => new([KnownHosts]) { Policy = policy };

    [Test]
    [Arguments(StrictHostKeyChecking.Yes)]
    [Arguments(StrictHostKeyChecking.AcceptNew)]
    [Arguments(StrictHostKeyChecking.Ask)]
    public async Task AHostKnownByItsRsaKeyOnly_IsAskedForThatKey(StrictHostKeyChecking policy)
    {
        File.WriteAllText(KnownHosts, Line(RsaKey));
        await Assert.That(await PresentedAsync(Verifier(policy))).IsEqualTo("ssh-rsa");
        await Assert.That(File.ReadAllText(KnownHosts)).IsEqualTo(Line(RsaKey)); // nothing new was recorded
    }

    [Test]
    public async Task AnUnknownHost_OrOneKnownByThePreferredType_GetsTheDefaultOrder()
    {
        File.WriteAllText(KnownHosts, Line(RsaKey, "other.example.com"));
        await Assert.That(await PresentedAsync(Verifier(StrictHostKeyChecking.AcceptNew))).IsEqualTo("ssh-ed25519");

        File.WriteAllText(KnownHosts, Line(RsaKey) + Line(Ed25519Key));
        await Assert.That(await PresentedAsync(Verifier(StrictHostKeyChecking.Yes))).IsEqualTo("ssh-ed25519");
    }

    [Test]
    public async Task AListThatReplacesTheDefaults_KeepsItsOrder()
    {
        File.WriteAllText(KnownHosts, Line(RsaKey) + Line(EcdsaKey));
        var list = SshAlgorithmList.Only("ecdsa-sha2-nistp256", "rsa-sha2-512");
        await Assert.That(await PresentedAsync(Verifier(StrictHostKeyChecking.Yes), list)).IsEqualTo("ecdsa-sha2-nistp256");

        File.WriteAllText(KnownHosts, Line(RsaKey));
        await Assert.That(async () => await PresentedAsync(Verifier(StrictHostKeyChecking.Yes), list)).Throws<SshHostKeyException>();
    }

    [Test]
    public async Task PinnedKeys_AreAskedFor()
    {
        var pinned = SshPublicKey.Parse($"ssh-rsa {Convert.ToBase64String(RsaKey.Blob)}");
        await Assert.That(await PresentedAsync(SshHostKeyVerifier.Pinned(pinned))).IsEqualTo("ssh-rsa");
    }

    [Test]
    public async Task EverySource_CountsForTheOrder_ButMarkedLinesAreNotKnownKeys()
    {
        var global = Path.Combine(_dir, "global");
        File.WriteAllText(KnownHosts, Line(RsaKey) + Line(Ed25519Key, marker: "@revoked "));
        File.WriteAllText(global, Line(EcdsaKey) + Line(Ed25519Key, marker: "@cert-authority "));
        var known = await new KnownHostsVerifier([KnownHosts], [global]).KnownHostKeysAsync(Host, 22, null, default);
        await Assert.That(known.KeyTypes).IsEquivalentTo(new[] { "ssh-rsa", "ecdsa-sha2-nistp256" });
        await Assert.That(known.HasAuthority).IsTrue();

        var reasons = new List<string>();
        var fromCommand = new KnownHostsVerifier([])
        {
            Command = (_, _, reason, _, _, _) =>
            {
                reasons.Add(reason);
                return Task.FromResult(KnownHostsFile.Parse(Line(EcdsaKey)));
            },
        };
        await Assert.That((await fromCommand.KnownHostKeysAsync(Host, 22, null, default)).KeyTypes).IsEquivalentTo(new[] { "ecdsa-sha2-nistp256" });
        await Assert.That(reasons).IsEquivalentTo(new[] { "ORDER" });
    }

    private static string Ordered(string? specification, bool authority, params string[] knownTypes)
    {
        var list = specification is null ? null : SshAlgorithmList.Parse(specification);
        var preferences = AlgorithmPreferences.FromOptions(new SshClientOptions
        {
            UserName = "tester",
            HostKeyVerifier = SshHostKeyVerifier.Pinned("SHA256:unused"),
            HostKeyAlgorithms = list,
        });
        return string.Join(",", preferences.WithKnownHostKeysFirst(new KnownHostKeys(authority, knownTypes)).HostKeys);
    }

    /// <summary>The ML-DSA hybrids end each list where the platform has them.</summary>
    private static readonly string Hybrids = string.Concat(Keys.MlDsaSupport.OfferedNames.Select(n => "," + n));

    [Test]
    public async Task KnownTypes_MoveToTheFront_KeepingTheirOrder()
    {
        await Assert.That(Ordered(null, false, "ssh-rsa", "ecdsa-sha2-nistp384"))
            .IsEqualTo("ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp521" + Hybrids);

        // As ssh: with a key of the most preferred type on record, the list is used as it is.
        await Assert.That(Ordered(null, false, "ssh-rsa", "ssh-ed25519")).IsEqualTo(string.Join(",", SshAlgorithms.DefaultHostKeys));
        await Assert.That(Ordered(null, false)).IsEqualTo(string.Join(",", SshAlgorithms.DefaultHostKeys));

        // A type this list does not allow is not added for being known.
        await Assert.That(Ordered("-rsa-*", false, "ssh-rsa")).IsEqualTo("ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521" + Hybrids);
    }

    [Test]
    public async Task WithAnAuthority_CertificatesComeFirst_ThenKnownTypes()
    {
        var order = Ordered(null, true, "ssh-rsa").Split(',');
        await Assert.That(order.Take(SshAlgorithms.CertificateHostKeys.Count)).IsEquivalentTo(SshAlgorithms.CertificateHostKeys);
        await Assert.That(order[SshAlgorithms.CertificateHostKeys.Count]).IsEqualTo("rsa-sha2-512");
    }

    [Test]
    public async Task APrependedList_IsReorderedToo_AsOpenSsh107Does()
    {
        await Assert.That(Ordered("^rsa-sha2-256", false, "ecdsa-sha2-nistp256"))
            .IsEqualTo("ecdsa-sha2-nistp256,rsa-sha2-256,ssh-ed25519,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512" + Hybrids);

        // The preferred type is known: the list as written, its certificates after the prepended names, as ssh's defaults hold them.
        var kept = Ordered("^rsa-sha2-256", true, "ssh-rsa").Split(',');
        await Assert.That(kept[0]).IsEqualTo("rsa-sha2-256");
        await Assert.That(kept[1]).IsEqualTo(Ed25519Cert);
        await Assert.That(kept.Count(k => k == "rsa-sha2-256")).IsEqualTo(1);

        await Assert.That(Ordered("^rsa-sha2-256", true).Split(',')[0]).IsEqualTo(Ed25519Cert);
    }
}
