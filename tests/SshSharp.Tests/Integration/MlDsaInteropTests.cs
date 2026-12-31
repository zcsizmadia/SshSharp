using SshSharp.Protocol;
using SshSharp.Tests.Keys;

namespace SshSharp.Tests.Integration;

/// <summary>
/// The ML-DSA hybrid keys (#487) against OpenSSH 10.7, whose own ssh-keygen runs on the server through the connection. Only the job with
/// that server runs them (Category=MlDsa): no older OpenSSH has these keys.
/// </summary>
[Category("Integration")]
[Category("MlDsa")]
public class MlDsaInteropTests
{
    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    private static async Task<SshClientOptions> OptionsAsync()
    {
        MlDsaSupport.Require();
        var options = await RealServer.OptionsAsync();
        if (options is null)
        {
            Skip.Test("SSHSHARP_TEST_SSHD, SSHSHARP_TEST_USER and a password are needed.");
        }

        return options!;
    }

    private static async Task<SshClient> ConnectAsync(SshClientOptions options)
    {
        var (host, port) = RealServer.Endpoint!.Value;
        return await SshClient.ConnectAsync(host, port, options, Timeout());
    }

    private static async Task<string> RunAsync(SshClient client, string command)
    {
        var result = await client.RunCommandAsync(command, Timeout());
        await Assert.That(result.ExitStatus).IsEqualTo(0).Because($"'{command}' said: {result.StandardErrorText}");
        return result.StandardOutputText;
    }

    private static SshClientOptions With(SshClientOptions options, SshPrivateKey key) => new()
    {
        UserName = options.UserName,
        PrivateKeys = [key],
        HostKeyVerifier = options.HostKeyVerifier,
    };

    [Test]
    [Arguments("ssh-mldsa44-ed25519")]
    [Arguments("ssh-mldsa87-p384")]
    public async Task TheServersHostKey_IsVerified_AlsoAtRekeying(string algorithm)
    {
        var options = await OptionsAsync();
        await using var client = await ConnectAsync(new SshClientOptions
        {
            UserName = options.UserName,
            Password = options.Password,
            HostKeyVerifier = options.HostKeyVerifier,
            HostKeyAlgorithms = SshAlgorithmList.Only(algorithm),
        });
        await Assert.That(client.HostKey.KeyType).IsEqualTo(algorithm);

        var file = "/etc/ssh/ssh_host_" + algorithm["ssh-".Length..].Replace('-', '_') + "_key.pub";
        var own = SshPublicKey.Parse(await RunAsync(client, "cat " + file));
        await Assert.That(client.HostKey.Fingerprint).IsEqualTo(own.Fingerprint);
        await Assert.That(await RunAsync(client, "ssh-keygen -lf " + file)).StartsWith($"{own.KeySizeBits} {own.Fingerprint} ");

        // The server re-keys every 32 KiB, and signs each exchange with this key.
        await Assert.That((await RunAsync(client, "head -c 200000 /dev/zero | tr '\\0' x")).Length).IsEqualTo(200000);
    }

    [Test]
    [Arguments(SshKeyType.MlDsa44Ed25519)]
    [Arguments(SshKeyType.MlDsa87P384)]
    public async Task AGeneratedKey_LogsIn_AndSoDoesACertificateFromAHybridAuthority(SshKeyType type)
    {
        var options = await OptionsAsync();
        using var key = SshPrivateKey.Generate(type, "mldsa-interop-" + type);
        using var authority = SshPrivateKey.Generate(type, "mldsa-interop-ca-" + type);
        using var certified = SshPrivateKey.Generate(type);
        await using var setup = await ConnectAsync(options);
        try
        {
            await RunAsync(setup, "umask 077; mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys <<'KEYS'\n"
                + $"{key.ToAuthorizedKeysLine()}\ncert-authority {authority.ToAuthorizedKeysLine()}\nKEYS");
            await using (var client = await ConnectAsync(With(options, key)))
            {
                await Assert.That(await RunAsync(client, "echo in")).IsEqualTo("in\n");
            }

            var certificate = await new SshCertificateBuilder(certified.GetPublicKey(), SshCertificateType.User, "mldsa-interop")
            {
                Principals = { options.UserName },
                ValidAfter = DateTimeOffset.UtcNow.AddHours(-1),
                ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
            }.SignAsync(authority, Timeout());
            await using (var client = await ConnectAsync(With(options, certified.WithCertificate(certificate))))
            {
                await Assert.That(await RunAsync(client, "echo certified")).IsEqualTo("certified\n");
            }

            // The key alone is not in authorized_keys.
            await Assert.That(async () => await ConnectAsync(With(options, certified))).Throws<SshAuthenticationException>();
        }
        finally
        {
            await RunAsync(setup, $"sed -i '/mldsa-interop-.*{type}$/d' ~/.ssh/authorized_keys");
        }
    }

    [Test]
    [Arguments("mldsa44-ed25519")]
    [Arguments("mldsa87-p384")]
    public async Task KeyFilesAndSignatures_GoBothWays_WithSshKeygen(string type)
    {
        await using var client = await ConnectAsync(await OptionsAsync());
        var directory = (await RunAsync(client, "mktemp -d")).Trim();
        try
        {
            // ssh-keygen's key, plain and encrypted, read here; its signature checked here.
            var passphrase = TestSecrets.Password;
            await RunAsync(client, $"cd {directory} && ssh-keygen -q -t {type} -N '' -C theirs -f plain && ssh-keygen -q -t {type} -N '{passphrase}' -f encrypted"
                + " && printf data > data && ssh-keygen -q -Y sign -n file -f plain data");
            using var plain = SshPrivateKey.Parse(await RunAsync(client, $"cat {directory}/plain"));
            await Assert.That(plain.ToAuthorizedKeysLine()).IsEqualTo((await RunAsync(client, $"cat {directory}/plain.pub")).Trim());
            using var encrypted = SshPrivateKey.Parse(await RunAsync(client, $"cat {directory}/encrypted"), passphrase);
            await Assert.That(encrypted.Fingerprint).IsEqualTo(SshPublicKey.Parse(await RunAsync(client, $"cat {directory}/encrypted.pub")).Fingerprint);
            var theirs = SshSignature.Parse(await RunAsync(client, $"cat {directory}/data.sig"));
            await Assert.That(theirs.Verify("data"u8, "file", plain.GetPublicKey())).IsTrue();

            // Ours, encrypted, read there; our signature and our certificate checked there.
            using var ours = SshPrivateKey.Generate(type == "mldsa44-ed25519" ? SshKeyType.MlDsa44Ed25519 : SshKeyType.MlDsa87P384, "ours");
            var signature = await SshSignature.SignAsync(ours, "data"u8.ToArray(), "file", cancellationToken: Timeout());
            var certificate = await new SshCertificateBuilder(plain.GetPublicKey(), SshCertificateType.User, "ours")
            {
                Principals = { "someone" },
                ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
            }.SignAsync(ours, Timeout());
            await RunAsync(client, $"umask 077; cd {directory}; cat > ours <<'E'\n{ours.ToOpenSshPrivateKey(passphrase)}\nE\n"
                + $"cat > ours.sig <<'E'\n{signature}\nE\nprintf '%s\\n' 'dev@example.com {ours.ToAuthorizedKeysLine()}' > signers\n"
                + $"echo '{certificate.ToAuthorizedKeysLine()}' > ours-cert.pub");
            var derived = SshPublicKey.Parse(await RunAsync(client, $"ssh-keygen -y -P '{passphrase}' -f {directory}/ours"));
            await Assert.That(derived.Fingerprint).IsEqualTo(ours.Fingerprint);
            await Assert.That(await RunAsync(client, $"cd {directory} && ssh-keygen -Y verify -f signers -I dev@example.com -n file -s ours.sig < data")).StartsWith("Good ");
            await Assert.That(await RunAsync(client, $"ssh-keygen -L -f {directory}/ours-cert.pub")).Contains(ours.Fingerprint);
        }
        finally
        {
            await RunAsync(client, $"rm -r {directory}");
        }
    }
}
