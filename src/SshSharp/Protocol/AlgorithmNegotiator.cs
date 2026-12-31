using SshSharp.Config;

namespace SshSharp.Protocol;

/// <summary>The client's ordered algorithm preferences.</summary>
internal sealed class AlgorithmPreferences
{
    public IReadOnlyList<string> Kex { get; init; } = SshAlgorithms.DefaultKex;

    public IReadOnlyList<string> HostKeys { get; init; } = SshAlgorithms.DefaultHostKeys;

    public IReadOnlyList<string> Ciphers { get; init; } = SshAlgorithms.DefaultCiphers;

    public IReadOnlyList<string> Macs { get; init; } = SshAlgorithms.DefaultMacs;

    public IReadOnlyList<string> Compression { get; init; } = SshAlgorithms.DefaultCompression;

    /// <summary>
    /// The signature algorithms public-key authentication may use (<c>PubkeyAcceptedAlgorithms</c>), most preferred first; null (the
    /// default) leaves each key's own algorithms, in its own order.
    /// </summary>
    public IReadOnlyList<string>? PublicKeys { get; init; }

    /// <summary>
    /// Whether <see cref="PublicKeys"/> allows nothing (an ssh_config <c>PubkeyAcceptedAlgorithms</c> that names only algorithms SshSharp
    /// does not implement): no key is offered.
    /// </summary>
    public bool NoPublicKeyAlgorithm => PublicKeys is { Count: 0 };

    /// <summary>
    /// The signature algorithms a certificate authority may have signed a host certificate with (<c>CASignatureAlgorithms</c>), which
    /// the host key verifier gets: SshSharp's set (<see cref="SshAlgorithms.CASignatures"/>), or the part of it a list leaves.
    /// </summary>
    public IReadOnlyList<string> CASignatures { get; init; } = SshAlgorithms.CASignatures;

    /// <summary>Whether the lists were restricted to FIPS-approved algorithms, which certificate host key algorithms added later must be too.</summary>
    public bool FipsMode { get; init; }

    /// <summary>
    /// Whether <see cref="Kex"/> was cut to the post-quantum hybrids (<see cref="RequiringPostQuantum"/>): a server without one then fails
    /// the key exchange with <see cref="SshPostQuantumRequiredException"/>, at the first key exchange and at every rekeying.
    /// </summary>
    public bool RequirePostQuantum { get; init; }

    /// <summary>
    /// The host key list as configured, which decides whether <see cref="WithKnownHostKeysFirst"/> may reorder it; null for the
    /// defaults.
    /// </summary>
    public SshAlgorithmList? HostKeySpecification { get; init; }

    /// <summary>The default preferences restricted to FIPS-approved algorithms.</summary>
    public static AlgorithmPreferences Fips() => new()
    {
        Kex = SshAlgorithms.FilterFips(SshAlgorithms.DefaultKex, AlgorithmKind.Kex),
        HostKeys = SshAlgorithms.FilterFips(SshAlgorithms.DefaultHostKeys, AlgorithmKind.HostKey),
        CASignatures = SshAlgorithms.FilterFips(SshAlgorithms.CASignatures, AlgorithmKind.CASignature),
        Ciphers = SshAlgorithms.FilterFips(SshAlgorithms.DefaultCiphers, AlgorithmKind.Cipher),
        Macs = SshAlgorithms.FilterFips(SshAlgorithms.DefaultMacs, AlgorithmKind.Mac),
        FipsMode = true,
    };

    /// <summary>
    /// Builds preferences from the algorithm specifications of a resolved <c>ssh_config</c> host (<c>+</c>, <c>-</c>, <c>^</c> and plain
    /// lists, with wildcards, as ssh applies them) applied to the defaults, optionally restricted to FIPS-approved algorithms. Names this
    /// library does not implement are dropped. <paramref name="compression"/>, when set, takes the place of the host's <c>Compression</c>.
    /// A <c>PubkeyAcceptedAlgorithms</c> that leaves nothing (<c>PubkeyAcceptedKeyTypes ssh-rsa</c>, common in older configurations, names
    /// only SHA-1 RSA, which SshSharp never uses) is not an error: no key is offered (<see cref="NoPublicKeyAlgorithm"/>), and the other
    /// authentication methods still work.
    /// </summary>
    /// <exception cref="SshException"><c>KexAlgorithms</c>, <c>HostKeyAlgorithms</c>, <c>Ciphers</c>, <c>MACs</c> or
    /// <c>CASignatureAlgorithms</c> leaves no algorithm of its kind that SshSharp can use (<see cref="SshFailureReason.ConnectFailed"/>).</exception>
    public static AlgorithmPreferences FromConfig(SshHostConfig config, bool fipsMode = false, bool? compression = null, bool requirePostQuantum = false)
    {
        ArgumentNullException.ThrowIfNull(config);
        var preferences = From(SshAlgorithmList.FromConfig(config.KexAlgorithms), SshAlgorithmList.FromConfig(config.HostKeyAlgorithms),
            SshAlgorithmList.FromConfig(config.Ciphers), SshAlgorithmList.FromConfig(config.Macs), SshAlgorithmList.FromConfig(config.PubkeyAcceptedAlgorithms),
            SshAlgorithmList.FromConfig(config.CASignatureAlgorithms), compression ?? config.Compression, fipsMode);
        if (requirePostQuantum)
        {
            preferences = preferences.RequiringPostQuantum();
        }

        // Said now, naming the directive, rather than as a negotiation failure that looks like the server's doing. An empty
        // PubkeyAcceptedAlgorithms is left out: it only means no key is offered (the connection logs that), and failing every connection
        // for it would turn away password logins that worked before the list was applied.
        if (Empty(preferences, "KexAlgorithms", "HostKeyAlgorithms", "Ciphers", "MACs", publicKeys: null, "CASignatureAlgorithms") is { } problem)
        {
            throw new SshException(SshFailureReason.ConnectFailed, $"ssh_config's {problem} that SshSharp can use{(fipsMode ? " in FIPS mode" : string.Empty)}.");
        }

        return preferences;
    }

    /// <summary>
    /// The CA signature algorithms an ssh_config <c>CASignatureAlgorithms</c> specification leaves, for a <see cref="KnownHostsVerifier"/>
    /// made from the configuration; null when it is unset (SshSharp's set applies).
    /// </summary>
    /// <exception cref="SshException">The list leaves no CA signature algorithm SshSharp accepts (<see cref="SshFailureReason.ConnectFailed"/>).</exception>
    public static IReadOnlyList<string>? CASignaturesFromConfig(string? specification)
    {
        if (SshAlgorithmList.FromConfig(specification) is not { } list)
        {
            return null;
        }

        var signatures = ResolveCASignatures(list);
        return signatures.Count > 0
            ? signatures
            : throw new SshException(SshFailureReason.ConnectFailed, "ssh_config's CASignatureAlgorithms leaves no CA signature algorithm that SshSharp can use.");
    }

    /// <summary>Builds preferences from the typed lists of <see cref="SshClientOptions"/>, whose names were checked when they were set.</summary>
    /// <exception cref="ArgumentException">A list leaves no algorithm of its kind that this platform (and FIPS mode) allows.</exception>
    public static AlgorithmPreferences FromOptions(SshClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var preferences = From(options.KexAlgorithms, options.HostKeyAlgorithms, options.Ciphers, options.Macs, options.PubkeyAcceptedAlgorithms,
            options.CASignatureAlgorithms, options.Compression, options.FipsMode);
        if (options.RequirePostQuantum)
        {
            preferences = preferences.RequiringPostQuantum();
        }

        // Said now, with the option named, rather than as a negotiation failure that looks like the server's doing.
        const string Options = nameof(SshClientOptions) + ".";
        if (Empty(preferences, Options + nameof(SshClientOptions.KexAlgorithms), Options + nameof(SshClientOptions.HostKeyAlgorithms),
            Options + nameof(SshClientOptions.Ciphers), Options + nameof(SshClientOptions.Macs), Options + nameof(SshClientOptions.PubkeyAcceptedAlgorithms),
            Options + nameof(SshClientOptions.CASignatureAlgorithms))
            is { } problem)
        {
            throw new ArgumentException($"{problem} that SshSharp can use on this platform{(options.FipsMode ? " in FIPS mode" : string.Empty)}.",
                nameof(options));
        }

        return preferences;
    }

    /// <summary>
    /// The first list that is empty, as "<c>name</c> leaves no <c>kind</c> algorithm", or null when none is. The public key list is
    /// checked only when <paramref name="publicKeys"/> names it.
    /// </summary>
    private static string? Empty(AlgorithmPreferences preferences, string kex, string hostKeys, string ciphers, string macs, string? publicKeys,
        string caSignatures)
    {
        foreach (var (list, name, kind) in new (IReadOnlyList<string>?, string?, string)[]
        {
            (preferences.Kex, kex, "key exchange"),
            (preferences.HostKeys, hostKeys, "host key"),
            (preferences.Ciphers, ciphers, "cipher"),
            (preferences.Macs, macs, "MAC"),
            (preferences.PublicKeys, publicKeys, "public key signature"),
            (preferences.CASignatures, caSignatures, "CA signature"),
        })
        {
            if (name is not null && list is { Count: 0 })
            {
                // RequirePostQuantum cut the list to the hybrids: say so, since the list alone would have left classic methods.
                return preferences.RequirePostQuantum && ReferenceEquals(list, preferences.Kex)
                    ? $"{name} leaves no post-quantum key exchange algorithm (RequirePostQuantum is on)"
                    : $"{name} leaves no {kind} algorithm";
            }
        }

        return null;
    }

    /// <summary>
    /// The defaults with each list applied, without the algorithms this platform lacks (ML-KEM before .NET 10), restricted to FIPS-approved
    /// ones in FIPS mode. The one path for both ssh_config and <see cref="SshClientOptions"/>, where lists apply as ssh applies them.
    /// Compression is a yes or no, as ssh's <c>Compression</c>, not a list: on, it is the fixed <c>zlib@openssh.com,none</c> (plain
    /// <c>zlib</c> can never be named), so it is never empty and needs no wildcard expansion. FIPS mode does not restrict it: zlib is not a
    /// cryptographic algorithm, and FIPS 140 says nothing about it.
    /// </summary>
    private static AlgorithmPreferences From(SshAlgorithmList? kex, SshAlgorithmList? hostKeys, SshAlgorithmList? ciphers, SshAlgorithmList? macs,
        SshAlgorithmList? publicKeys, SshAlgorithmList? caSignatures, bool compression, bool fipsMode)
    {
        IReadOnlyList<string> Resolve(SshAlgorithmList? spec, IReadOnlyList<string> defaults, AlgorithmKind kind)
        {
            var list = spec is null ? defaults : spec.Apply(defaults, Known(kind));
            list = [.. list.Where(n => IsImplemented(n, kind))];
            return fipsMode ? SshAlgorithms.FilterFips(list, kind) : list;
        }

        return new AlgorithmPreferences
        {
            Kex = Resolve(kex, SshAlgorithms.DefaultKex, AlgorithmKind.Kex),
            HostKeys = Resolve(hostKeys, SshAlgorithms.DefaultHostKeys, AlgorithmKind.HostKey),
            Ciphers = Resolve(ciphers, SshAlgorithms.DefaultCiphers, AlgorithmKind.Cipher),
            Macs = Resolve(macs, SshAlgorithms.DefaultMacs, AlgorithmKind.Mac),
            Compression = compression ? SshAlgorithms.EnabledCompression : SshAlgorithms.DefaultCompression,

            // FIPS mode does not restrict the client's own keys (FilterFips keeps them all), as before this list was applied.
            PublicKeys = publicKeys is null ? null : Resolve(publicKeys, SshAlgorithms.PublicKeySignatures, AlgorithmKind.PublicKey),
            // FIPS mode narrows it as it narrows the host keys: a host certificate signed with Ed25519 is trusted on a signature FIPS mode
            // does not accept from a host key, so such a certificate cannot be used, and its key is checked as a plain key.
            CASignatures = fipsMode
                ? SshAlgorithms.FilterFips(caSignatures is null ? SshAlgorithms.CASignatures : ResolveCASignatures(caSignatures), AlgorithmKind.CASignature)
                : caSignatures is null ? SshAlgorithms.CASignatures : ResolveCASignatures(caSignatures),
            HostKeySpecification = hostKeys,
            FipsMode = fipsMode,
        };
    }

    /// <summary>
    /// A <c>CASignatureAlgorithms</c> list applied to SshSharp's set, then cut back to it: the list can only narrow the set, so SHA-1
    /// <c>ssh-rsa</c> and the <c>sk-*</c> algorithms, which a <c>+</c> list adds back in ssh, stay refused (dropped, as names SshSharp
    /// does not implement are from the other lists). FIPS mode does not restrict it: FIPS mode governs what is negotiated, and an
    /// authority's signature is checked after that, as before the list existed.
    /// </summary>
    private static IReadOnlyList<string> ResolveCASignatures(SshAlgorithmList list) =>
        [.. list.Apply(SshAlgorithms.CASignatures, Known(AlgorithmKind.CASignature)).Where(n => IsImplemented(n, AlgorithmKind.CASignature))];

    /// <summary>
    /// Checks a list set on <see cref="SshClientOptions"/>: every name (and every pattern without wildcards) must be an algorithm of
    /// <paramref name="kind"/> that SshSharp knows, so a typo is reported rather than quietly matching nothing.
    /// </summary>
    /// <exception cref="ArgumentException">A name is not one SshSharp knows for this kind.</exception>
    public static SshAlgorithmList? Validate(SshAlgorithmList? list, AlgorithmKind kind, string parameterName)
    {
        if (list is null)
        {
            return null;
        }

        var known = Known(kind);
        foreach (var name in list.Algorithms)
        {
            if (list.IsRemoval && name.AsSpan().IndexOfAny('*', '?') >= 0)
            {
                continue;
            }

            if (!known.Contains(name, StringComparer.Ordinal))
            {
                var what = kind switch
                {
                    AlgorithmKind.Kex => "key exchange algorithm",
                    AlgorithmKind.HostKey => "host key algorithm",
                    AlgorithmKind.Cipher => "cipher",
                    AlgorithmKind.PublicKey => "public key signature algorithm",
                    AlgorithmKind.CASignature => "CA signature algorithm",
                    _ => "MAC",
                };
                throw new ArgumentException($"'{name}' is not a {what} SshSharp supports. Supported: {string.Join(", ", known)}.", parameterName);
            }
        }

        return list;
    }

    /// <summary>Every name SshSharp knows for <paramref name="kind"/>, also those this platform lacks (they are dropped when resolved).</summary>
    private static IReadOnlyList<string> Known(AlgorithmKind kind) => kind switch
    {
        AlgorithmKind.Kex => SshAlgorithms.AllKex,
        AlgorithmKind.HostKey => [.. SshAlgorithms.DefaultHostKeys, .. SshAlgorithms.CertificateHostKeys],
        AlgorithmKind.Cipher => SshAlgorithms.CipherNames,
        AlgorithmKind.Mac => SshAlgorithms.MacNames,
        AlgorithmKind.PublicKey => SshAlgorithms.PublicKeySignatures,
        AlgorithmKind.CASignature => SshAlgorithms.CASignatures,
        _ => [],
    };

    /// <summary>
    /// These preferences with the host key algorithms the client can check in front, as ssh's <c>order_hostkeyalgs</c> puts them: the
    /// certificate algorithms when an authority is trusted for the host, and those of the key types known for it. The rest keep their
    /// order behind them. When a key of the most preferred type is known, the list stays as it is.
    /// <para>
    /// ssh does this when <c>HostKeyAlgorithms</c> is the default or a <c>+</c>, <c>-</c> or <c>^</c> change to it, so a plain list is kept
    /// as written, with the certificate algorithms it names, if any. ssh's defaults include the certificate algorithms; here they are
    /// added when an authority is trusted. A <c>-</c> list removes one only when one of its patterns matches it: <c>-ssh-ed25519</c>
    /// leaves <c>ssh-ed25519-cert-v01@openssh.com</c>, as in ssh, and <c>-*-cert-v01@openssh.com</c> removes them all. In FIPS mode only
    /// approved ones are added.
    /// </para>
    /// </summary>
    public AlgorithmPreferences WithKnownHostKeysFirst(KnownHostKeys known)
    {
        ArgumentNullException.ThrowIfNull(known);
        if (HostKeySpecification is { ReplacesDefaults: true })
        {
            return this;
        }

        var all = known.HasAuthority ? WithCertificates() : HostKeys;
        bool IsKnown(string algorithm) => known.KeyTypes.Contains(KeyTypeOf(algorithm));
        if (all.Count > 0 && !IsKnown(all[0]))
        {
            bool IsFirst(string algorithm) => IsKnown(algorithm) || (known.HasAuthority && SshCertificate.IsCertificateAlgorithm(algorithm));
            all = [.. all.Where(IsFirst), .. all.Where(a => !IsFirst(a))];
        }

        return new()
        {
            Kex = Kex,
            HostKeys = all,
            Ciphers = Ciphers,
            Macs = Macs,
            Compression = Compression,
            PublicKeys = PublicKeys,
            CASignatures = CASignatures,
            HostKeySpecification = HostKeySpecification,
            FipsMode = FipsMode,
            RequirePostQuantum = RequirePostQuantum,
        };
    }

    /// <summary>The host key list with the certificate algorithms where ssh's defaults hold them: before the plain ones, but after the names of a <c>^</c> list.</summary>
    private List<string> WithCertificates()
    {
        var prepended = HostKeySpecification is { IsPrepend: true } list ? list.Apply([], Known(AlgorithmKind.HostKey)) : [];
        var certificates = SshAlgorithms.CertificateHostKeys.Where(c => HostKeys.Contains(c)
            || (HostKeySpecification?.Removes(c) != true && (!FipsMode || SshAlgorithms.FilterFips([c], AlgorithmKind.HostKey).Count > 0)));
        return [.. HostKeys.Where(prepended.Contains), .. certificates.Where(c => !prepended.Contains(c)),
            .. HostKeys.Where(h => !prepended.Contains(h) && !SshCertificate.IsCertificateAlgorithm(h))];
    }

    /// <summary>The type of the plain key a host key algorithm uses: RSA has one type for its two signature algorithms.</summary>
    private static string KeyTypeOf(string algorithm) =>
        SshCertificate.BaseAlgorithm(algorithm) is var plain && plain is SshAlgorithms.RsaSha2_512 or SshAlgorithms.RsaSha2_256 ? "ssh-rsa" : plain;

    /// <summary>
    /// These preferences with the key exchange cut to the post-quantum hybrids (<see cref="SshAlgorithms.IsPostQuantum"/>), in their order.
    /// The list may be left empty (a list that names none, or FIPS mode where the platform lacks ML-KEM): the callers say so, naming the
    /// setting, before anything is sent.
    /// </summary>
    public AlgorithmPreferences RequiringPostQuantum() => RequirePostQuantum ? this : new()
    {
        Kex = [.. Kex.Where(SshAlgorithms.IsPostQuantum)],
        HostKeys = HostKeys,
        Ciphers = Ciphers,
        Macs = Macs,
        Compression = Compression,
        PublicKeys = PublicKeys,
        CASignatures = CASignatures,
        HostKeySpecification = HostKeySpecification,
        FipsMode = FipsMode,
        RequirePostQuantum = true,
    };

    // Stryker disable once Boolean : every kind has its arm, so the last one is never taken
    private static bool IsImplemented(string name, AlgorithmKind kind) => kind switch
    {
        AlgorithmKind.Cipher => SshAlgorithms.IsKnownCipher(name),
        AlgorithmKind.Mac => SshAlgorithms.IsKnownMac(name),
        AlgorithmKind.Kex => SshAlgorithms.DefaultKex.Contains(name),
        AlgorithmKind.HostKey => SshAlgorithms.DefaultHostKeys.Contains(name) || SshAlgorithms.CertificateHostKeys.Contains(name),
        AlgorithmKind.PublicKey => SshAlgorithms.PublicKeySignatures.Contains(name),
        AlgorithmKind.CASignature => SshAlgorithms.CASignatures.Contains(name),
        _ => true,
    };
}

/// <summary>The algorithms chosen for a key exchange.</summary>
internal sealed record NegotiatedAlgorithms(
    string Kex,
    string HostKey,
    string CipherClientToServer,
    string CipherServerToClient,
    string MacClientToServer,
    string MacServerToClient,
    string CompressionClientToServer,
    string CompressionServerToClient,
    bool StrictKex,
    bool ServerSupportsExtInfo,
    bool ServerGuessedWrong);

/// <summary>Picks algorithms per RFC 4253 section 7.1: the first algorithm in the client's list that the server also offers.</summary>
internal static class AlgorithmNegotiator
{
    /// <summary>Picks the algorithms of a key exchange from both KEXINIT messages, the client's preference first.</summary>
    /// <param name="client">The client's KEXINIT.</param>
    /// <param name="server">The server's KEXINIT.</param>
    /// <param name="requirePostQuantum">Whether the client offered only post-quantum methods because one is required: a server without one
    /// then fails with <see cref="SshPostQuantumRequiredException"/>, which says so, rather than as a plain mismatch.</param>
    public static NegotiatedAlgorithms Negotiate(KexInitMessage client, KexInitMessage server, bool requirePostQuantum = false)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(server);

        if (requirePostQuantum && TryPick(client.KexAlgorithms, server.KexAlgorithms, IsRealKex) is null)
        {
            IReadOnlyList<string> offered = [.. server.KexAlgorithms.Where(IsRealKex)];
            throw new SshPostQuantumRequiredException(
                $"The server offers no post-quantum key exchange, and one is required (RequirePostQuantum). Server offered: {string.Join(',', offered)}.",
                offered);
        }

        var kex = Pick("key exchange", client.KexAlgorithms, server.KexAlgorithms, IsRealKex);
        var hostKey = Pick("host key", client.ServerHostKeyAlgorithms, server.ServerHostKeyAlgorithms);
        var cipherC2S = Pick("encryption (client to server)", client.EncryptionClientToServer, server.EncryptionClientToServer);
        var cipherS2C = Pick("encryption (server to client)", client.EncryptionServerToClient, server.EncryptionServerToClient);

        // AEAD ciphers authenticate themselves: the MAC is not used, so (like OpenSSH) a MAC list without a match is no reason to fail.
        var macC2S = IsAead(cipherC2S)
            ? TryPick(client.MacClientToServer, server.MacClientToServer) ?? string.Empty
            : Pick("MAC (client to server)", client.MacClientToServer, server.MacClientToServer);
        var macS2C = IsAead(cipherS2C)
            ? TryPick(client.MacServerToClient, server.MacServerToClient) ?? string.Empty
            : Pick("MAC (server to client)", client.MacServerToClient, server.MacServerToClient);
        var compC2S = Pick("compression (client to server)", client.CompressionClientToServer, server.CompressionClientToServer);
        var compS2C = Pick("compression (server to client)", client.CompressionServerToClient, server.CompressionServerToClient);

        var strict = client.KexAlgorithms.Contains(SshAlgorithms.StrictKexClient) && server.KexAlgorithms.Contains(SshAlgorithms.StrictKexServer);
        var extInfo = server.KexAlgorithms.Contains(SshAlgorithms.ExtInfoServer);

        // If the server's first-packet guess used a different kex or host key than the negotiated ones, that packet must be discarded.
        // Stryker disable once Linq : the kex was picked from the server's list, so it has a real one and First finds it too
        var guessedWrong = server.FirstKexPacketFollows
            && (server.KexAlgorithms.FirstOrDefault(IsRealKex) != kex || server.ServerHostKeyAlgorithms[0] != hostKey);

        return new NegotiatedAlgorithms(kex, hostKey, cipherC2S, cipherS2C, macC2S, macS2C, compC2S, compS2C, strict, extInfo, guessedWrong);
    }

    private static bool IsRealKex(string name) =>
        name is not (SshAlgorithms.ExtInfoClient or SshAlgorithms.ExtInfoServer or SshAlgorithms.StrictKexClient or SshAlgorithms.StrictKexServer);

    private static bool IsAead(string cipher) => SshAlgorithms.TryGetCipher(cipher, out var info) && info.IsAead;

    private static string? TryPick(IReadOnlyList<string> client, IReadOnlyList<string> server, Func<string, bool>? accept = null)
    {
        foreach (var name in client)
        {
            if ((accept is null || accept(name)) && server.Contains(name))
            {
                return name;
            }
        }

        return null;
    }

    private static string Pick(string what, IReadOnlyList<string> client, IReadOnlyList<string> server, Func<string, bool>? accept = null)
    {
        if (TryPick(client, server, accept) is { } name)
        {
            return name;
        }

        throw new SshException(
            SshFailureReason.KeyExchangeFailed,
            $"No matching {what} algorithm. Client offered: {string.Join(',', client)}. Server offered: {string.Join(',', server)}.");
    }
}
