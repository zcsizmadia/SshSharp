using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace SshSharp;

/// <summary>What a <see cref="SshHostKeyVerifier"/> is asked to decide: which host this is and the key it proved it holds.</summary>
public sealed class SshHostKeyContext
{
    internal SshHostKeyContext(string? host, int port, string? hostKeyAlias, SshHostKey hostKey)
    {
        Host = host;
        Port = port;
        HostKeyAlias = hostKeyAlias;
        HostKey = hostKey;
    }

    /// <summary>The host name or address that was connected to, or null when connecting over a caller-supplied stream.</summary>
    public string? Host { get; }

    /// <summary>The port that was connected to (22 when connecting over a stream).</summary>
    public int Port { get; }

    /// <summary>The <see cref="SshClientOptions.HostKeyAlias"/>, if set: host keys are looked up and recorded under this name instead.</summary>
    public string? HostKeyAlias { get; }

    /// <summary>The key the server proved possession of during key exchange.</summary>
    public SshHostKey HostKey { get; }

    /// <summary>
    /// The name and port to look the key up under in <c>known_hosts</c>, as <c>ssh</c> does: the alias (with the default port) when set,
    /// otherwise the host and port. Null when neither is known.
    /// </summary>
    public KnownHostsLookup? KnownHostsLookup => HostKeyAlias is { } alias ? new(alias, 22) : Host is { } host ? new(host, Port) : null;

    /// <summary>The connection's logger (<see cref="SshClientOptions.Logger"/>), for what a built-in verifier reports without refusing.</summary>
    internal ILogger Logger { get; init; } = NullLogger.Instance;

    /// <summary>
    /// The signature algorithms a certificate authority may have signed a host certificate with (<see cref="SshClientOptions.CASignatureAlgorithms"/>,
    /// or ssh_config's <c>CASignatureAlgorithms</c>), for a built-in verifier that trusts certificate authorities.
    /// </summary>
    internal IReadOnlyList<string> CASignatureAlgorithms { get; init; } = Protocol.SshAlgorithms.CASignatures;
}

/// <summary>The name and port a host key is looked up under in <c>known_hosts</c> (see <see cref="SshHostKeyContext.KnownHostsLookup"/>).</summary>
/// <param name="Name">The host name, address or <see cref="SshClientOptions.HostKeyAlias"/>.</param>
/// <param name="Port">The port; <c>known_hosts</c> writes a port other than 22 as <c>[name]:port</c>.</param>
public sealed record KnownHostsLookup(string Name, int Port);

/// <summary>A verifier's decision about a host key.</summary>
public readonly record struct SshHostKeyVerdict
{
    private SshHostKeyVerdict(bool isAccepted, string? reason, bool isUntrusted = false)
    {
        IsAccepted = isAccepted;
        Reason = reason;
        IsUntrusted = isUntrusted;
    }

    /// <summary>Whether the key is trusted.</summary>
    public bool IsAccepted { get; }

    /// <summary>Why the key was rejected (becomes the <see cref="SshHostKeyException"/> message).</summary>
    public string? Reason { get; }

    /// <summary>
    /// The key was not known and was recorded without the user confirming it (<see cref="Config.StrictHostKeyChecking.AcceptNew"/>): trusted on
    /// first use, which ssh does not let update known_hosts further on the same connection.
    /// </summary>
    internal bool Learned { get; init; }

    /// <summary>Trust the key.</summary>
    public static SshHostKeyVerdict Accept() => new(true, null);

    /// <summary>
    /// The key was accepted although it does not match the one recorded for the host (<see cref="Config.StrictHostKeyChecking.No"/>): the
    /// connection goes on, but the server is not known to be the host, so nothing a man in the middle could use is sent to it or offered
    /// to it (passwords, keyboard-interactive answers, the forwarded agent, port forwardings), as ssh does.
    /// </summary>
    internal bool IsUntrusted { get; }

    /// <summary>Accept a key that has changed, without trusting it (see <see cref="IsUntrusted"/>).</summary>
    internal static SshHostKeyVerdict AcceptUntrusted() => new(true, null, isUntrusted: true);

    /// <summary>Refuse the key, with the reason the connection fails with.</summary>
    public static SshHostKeyVerdict Reject(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        return new(false, reason);
    }
}

/// <summary>What a verifier already trusts for a host, which decides the host key algorithms the server is asked for first.</summary>
/// <param name="HasAuthority">Whether a certificate authority is trusted for the host, so a host certificate would be checked.</param>
/// <param name="KeyTypes">The types of the plain keys trusted for the host (<c>ssh-rsa</c>, not its signature algorithms).</param>
internal sealed record KnownHostKeys(bool HasAuthority, IReadOnlyCollection<string> KeyTypes)
{
    /// <summary>Nothing is known: the algorithms keep their order.</summary>
    public static KnownHostKeys None { get; } = new(false, []);
}

/// <summary>
/// Decides whether to trust a server's host key. Use <see cref="KnownHostsVerifier"/> for OpenSSH <c>known_hosts</c> behaviour,
/// <see cref="Pinned(string[])"/> for fixed fingerprints or <see cref="Pinned(SshPublicKey[])"/> for fixed keys, or <see cref="FromDelegate"/> for your own logic.
/// </summary>
public abstract class SshHostKeyVerifier
{
    /// <summary>Decides whether to trust the key in <paramref name="context"/>.</summary>
    public abstract ValueTask<SshHostKeyVerdict> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken);

    /// <summary>What the verifier already trusts for the host, so that the connection asks the server for a key it can check.</summary>
    internal virtual ValueTask<KnownHostKeys> KnownHostKeysAsync(string? host, int port, string? hostKeyAlias, CancellationToken cancellationToken) =>
        ValueTask.FromResult(KnownHostKeys.None);

    /// <summary>A verifier that calls <paramref name="verify"/>: true trusts the key.</summary>
    public static SshHostKeyVerifier FromDelegate(Func<SshHostKeyContext, CancellationToken, ValueTask<bool>> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        return new DelegateVerifier(verify);
    }

    /// <summary>Trusts only keys with one of these OpenSSH SHA-256 fingerprints (<c>SHA256:...</c>, as <c>ssh-keygen -lf</c> prints).</summary>
    /// <remarks>A fingerprint does not say its key's type, so the server presents the key it has of the most preferred type
    /// (<see cref="SshClientOptions.HostKeyAlgorithms"/>): pin that one's fingerprint, or pin the keys themselves.</remarks>
    public static SshHostKeyVerifier Pinned(params string[] fingerprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);
        if (fingerprints.Length == 0)
        {
            throw new ArgumentException("At least one fingerprint is required.", nameof(fingerprints));
        }

        return new PinnedVerifier([.. fingerprints]);
    }

    /// <summary>
    /// Trusts only these keys: the server's key must be one of them, byte for byte (for a host certificate, the certified key). Read
    /// them with <see cref="SshPublicKey.Parse"/> from the server's <c>/etc/ssh/ssh_host_*_key.pub</c> files. The client asks the server
    /// for keys of these types first.
    /// </summary>
    /// <exception cref="ArgumentException">No key was given, or a key is null.</exception>
    public static SshHostKeyVerifier Pinned(params SshPublicKey[] keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Length == 0)
        {
            throw new ArgumentException("At least one key is required.", nameof(keys));
        }

        if (Array.Exists(keys, k => k is null))
        {
            throw new ArgumentException("A pinned key must not be null.", nameof(keys));
        }

        return new PinnedKeysVerifier([.. keys]);
    }

    private sealed class DelegateVerifier(Func<SshHostKeyContext, CancellationToken, ValueTask<bool>> verify) : SshHostKeyVerifier
    {
        public override async ValueTask<SshHostKeyVerdict> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            await verify(context, cancellationToken).ConfigureAwait(false)
                ? SshHostKeyVerdict.Accept()
                : SshHostKeyVerdict.Reject($"The host key {context.HostKey.Fingerprint} was not accepted.");
    }

    private sealed class PinnedVerifier(string[] fingerprints) : SshHostKeyVerifier
    {
        public override ValueTask<SshHostKeyVerdict> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(Array.Exists(fingerprints, f => string.Equals(f, context.HostKey.Fingerprint, StringComparison.Ordinal))
                ? SshHostKeyVerdict.Accept()
                : SshHostKeyVerdict.Reject($"The host key {context.HostKey.Fingerprint} is not one of the pinned fingerprints."));
    }

    private sealed class PinnedKeysVerifier(SshPublicKey[] keys) : SshHostKeyVerifier
    {
        internal override ValueTask<KnownHostKeys> KnownHostKeysAsync(string? host, int port, string? hostKeyAlias, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new KnownHostKeys(HasAuthority: false, [.. keys.Select(k => k.KeyType)]));

        public override ValueTask<SshHostKeyVerdict> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(Array.Exists(keys, k => k.Blob.Span.SequenceEqual(context.HostKey.PublicKey.Span))
                ? SshHostKeyVerdict.Accept()
                : SshHostKeyVerdict.Reject($"The host key {context.HostKey.Fingerprint} is not one of the pinned keys."));
    }
}
