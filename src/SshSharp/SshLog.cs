using Microsoft.Extensions.Logging;

namespace SshSharp;

/// <summary>Log messages. None of them include passwords, key material, command text, user names or host names.</summary>
internal static partial class SshLog
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Debug, Message = "Server identification: {Identification}")]
    public static partial void ServerIdentified(ILogger logger, string identification);

    [LoggerMessage(EventId = 2, Level = LogLevel.Debug, Message = "Negotiated key exchange {Kex}, host key {HostKey}, cipher {CipherClientToServer}/{CipherServerToClient}, strict key exchange {Strict}")]
    public static partial void Negotiated(ILogger logger, string kex, string hostKey, string cipherClientToServer, string cipherServerToClient, bool strict);

    [LoggerMessage(EventId = 3, Level = LogLevel.Debug, Message = "Key exchange {Count} completed")]
    public static partial void KeyExchangeCompleted(ILogger logger, int count);

    [LoggerMessage(EventId = 4, Level = LogLevel.Debug, Message = "Starting a key re-exchange ({Reason})")]
    public static partial void RekeyStarting(ILogger logger, string reason);

    [LoggerMessage(EventId = 5, Level = LogLevel.Information, Message = "Connected: {Kex}, {Cipher}, host key {KeyType} {Fingerprint}")]
    public static partial void Connected(ILogger logger, string kex, string cipher, string keyType, string fingerprint);

    [LoggerMessage(EventId = 6, Level = LogLevel.Warning, Message = "The host key {Fingerprint} was not accepted")]
    public static partial void HostKeyRejected(ILogger logger, string fingerprint);

    [LoggerMessage(EventId = 7, Level = LogLevel.Debug, Message = "Authenticating with method {Method}")]
    public static partial void Authenticating(ILogger logger, string method);

    [LoggerMessage(EventId = 8, Level = LogLevel.Information, Message = "Authenticated with method {Method}")]
    public static partial void Authenticated(ILogger logger, string method);

    [LoggerMessage(EventId = 9, Level = LogLevel.Warning, Message = "Authentication failed; the server accepts: {Methods}")]
    public static partial void AuthenticationFailed(ILogger logger, string methods);

    [LoggerMessage(EventId = 10, Level = LogLevel.Debug, Message = "Channel {Id} opened")]
    public static partial void ChannelOpened(ILogger logger, uint id);

    [LoggerMessage(EventId = 11, Level = LogLevel.Debug, Message = "Channel {Id} closed")]
    public static partial void ChannelClosed(ILogger logger, uint id);

    [LoggerMessage(EventId = 12, Level = LogLevel.Debug, Message = "Running a command ({Length} characters) on channel {Id}")]
    public static partial void CommandStarting(ILogger logger, int length, uint id);

    [LoggerMessage(EventId = 13, Level = LogLevel.Debug, Message = "Command on channel {Id} finished with exit status {ExitStatus} and signal {ExitSignal}")]
    public static partial void CommandFinished(ILogger logger, uint id, int? exitStatus, string? exitSignal);

    // Warning, or Debug past PeerLogLimiter's burst: the server can send any number of them.
    [LoggerMessage(EventId = 14, Message = "Received message {Type}, which this client does not implement")]
    public static partial void UnimplementedMessage(ILogger logger, LogLevel level, byte type);

    [LoggerMessage(EventId = 15, Level = LogLevel.Error, Message = "The connection failed")]
    public static partial void ConnectionFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 16, Level = LogLevel.Debug, Message = "Disconnecting")]
    public static partial void Disconnecting(ILogger logger);

    [LoggerMessage(EventId = 17, Level = LogLevel.Information, Message = "Identity file {FileName} was skipped: {Reason}")]
    public static partial void IdentitySkipped(ILogger logger, string fileName, string reason);

    [LoggerMessage(EventId = 18, Level = LogLevel.Information, Message = "known_hosts updated: {Added} host key(s) the server proved it holds added, {Removed} it no longer announces removed (UpdateHostKeys)")]
    public static partial void HostKeysUpdated(ILogger logger, int added, int removed);

    [LoggerMessage(EventId = 19, Level = LogLevel.Debug, Message = "Host key update skipped: {Reason}")]
    public static partial void HostKeyUpdateSkipped(ILogger logger, string reason);

    [LoggerMessage(EventId = 20, Level = LogLevel.Debug, Message = "Started a {Kind} session on channel {Id} (terminal: {Terminal})")]
    public static partial void SessionStarted(ILogger logger, string kind, uint id, bool terminal);

    [LoggerMessage(EventId = 21, Level = LogLevel.Debug, Message = "Session on channel {Id} closed with exit status {ExitStatus} and signal {ExitSignal}")]
    public static partial void SessionClosed(ILogger logger, uint id, int? exitStatus, string? exitSignal);

    [LoggerMessage(EventId = 22, Level = LogLevel.Information, Message = "Agent key {Fingerprint} was skipped: {Reason}")]
    public static partial void AgentKeySkipped(ILogger logger, string fingerprint, AgentFailure reason);

    [LoggerMessage(EventId = 23, Level = LogLevel.Debug, Message = "The SSH agent was not used: {Reason}")]
    public static partial void AgentUnavailable(ILogger logger, AgentFailure reason);

    /// <summary>
    /// Why the agent failed, as logged: formatted only when the message is written, and never with the agent's socket or pipe path
    /// (<see cref="SshAgent.LogReason"/>), which can hold the user's name. The exception stays private: a structured log sink records a
    /// logged value's public properties, and the exception (or an inner <see cref="IOException"/>) can quote that path.
    /// </summary>
    internal readonly struct AgentFailure(Exception error)
    {
        private readonly Exception _error = error;

        public override string ToString() => SshAgent.LogReason(_error);
    }

    [LoggerMessage(EventId = 24, Level = LogLevel.Information, Message = "Forwarding {LocalEndPoint} to remote port {RemotePort}")]
    public static partial void ForwardingStarted(ILogger logger, string localEndPoint, int remotePort);

    [LoggerMessage(EventId = 25, Level = LogLevel.Information, Message = "Stopped forwarding {LocalEndPoint}")]
    public static partial void ForwardingStopped(ILogger logger, string localEndPoint);

    [LoggerMessage(EventId = 26, Level = LogLevel.Warning, Message = "A connection forwarded to remote port {RemotePort} was refused: {Reason}")]
    public static partial void ForwardingRefused(ILogger logger, int remotePort, string reason);

    [LoggerMessage(EventId = 27, Level = LogLevel.Information, Message = "The server forwards its port {RemotePort} to local port {LocalPort}")]
    public static partial void RemoteForwardingStarted(ILogger logger, int remotePort, int localPort);

    // Warning, or Debug past PeerLogLimiter's burst: whoever connects to the forwarded port decides how often.
    [LoggerMessage(EventId = 28, Message = "A connection forwarded to local port {LocalPort} could not be made: {Reason}")]
    public static partial void RemoteForwardingConnectFailed(ILogger logger, LogLevel level, int localPort, string reason);

    [LoggerMessage(EventId = 29, Level = LogLevel.Warning, Message = "{Keyword} number {Index} for this host was skipped: {Reason}")]
    public static partial void ConfiguredForwardingSkipped(ILogger logger, string keyword, int index, string reason);

    [LoggerMessage(EventId = 30, Level = LogLevel.Information, Message = "The key exchange {Kex} is not post-quantum: traffic recorded now could be decrypted by a future quantum computer. The server needs to offer a post-quantum key exchange: mlkem768x25519-sha256 (OpenSSH 9.9 or later), sntrup761x25519-sha512 (OpenSSH 8.5 or later), or in FIPS mode mlkem768nistp256-sha256 or mlkem1024nistp384-sha384")]
    public static partial void KeyExchangeNotPostQuantum(ILogger logger, string kex);

    [LoggerMessage(EventId = 31, Level = LogLevel.Information, Message = "The server forwards its port {RemotePort} to a SOCKS proxy on this machine (remote dynamic forwarding)")]
    public static partial void RemoteDynamicForwardingStarted(ILogger logger, int remotePort);

    [LoggerMessage(EventId = 33, Level = LogLevel.Information, Message = "The server forwards a Unix socket to this machine (streamlocal-forward)")]
    public static partial void RemoteSocketForwardingStarted(ILogger logger);

    [LoggerMessage(EventId = 40, Level = LogLevel.Debug, Message = "Kerberos (gssapi-with-mic) is not available here: {Reason}")]
    public static partial void GssapiUnavailable(ILogger logger, string reason);

    [LoggerMessage(EventId = 34, Level = LogLevel.Information, Message = "Key {Fingerprint} was added to the agent (AddKeysToAgent)")]
    public static partial void KeyAddedToAgent(ILogger logger, string fingerprint);

    [LoggerMessage(EventId = 41, Level = LogLevel.Information, Message = "Channel {Id} ({Type}) carried no data for {Seconds} s and was closed (ChannelTimeout)")]
    public static partial void ChannelTimedOut(ILogger logger, uint id, string type, int seconds);

    // Warning, or Debug past PeerLogLimiter's burst, as for EventId 28.
    [LoggerMessage(EventId = 32, Message = "A connection through remote dynamic forwarding on port {RemotePort} was not made: {Reason}")]
    public static partial void RemoteDynamicConnectFailed(ILogger logger, LogLevel level, int remotePort, string reason);

    [LoggerMessage(EventId = 42, Level = LogLevel.Information, Message = "The server forwards its port {RemotePort} to a handler in this process")]
    public static partial void RemoteHandlerForwardingStarted(ILogger logger, int remotePort);

    [LoggerMessage(EventId = 43, Level = LogLevel.Information, Message = "The server forwards a Unix socket to a handler in this process (streamlocal-forward)")]
    public static partial void RemoteSocketHandlerForwardingStarted(ILogger logger);

    // The exception's type only: its message is the application's, and can name hosts or carry the data it was handling.
    [LoggerMessage(EventId = 44, Level = LogLevel.Warning, Message = "The handler for a connection forwarded from remote port {RemotePort} (0 for a Unix socket) failed with {ExceptionType}; that connection was closed")]
    public static partial void RemoteForwardingHandlerFailed(ILogger logger, int remotePort, string exceptionType);

    // Information, or Debug past PeerLogLimiter's burst: the server's side decides how many requests it sends.
    [LoggerMessage(EventId = 45, Message = "A forwarded agent request ({Operation}) for key {Fingerprint} was refused by ForwardAgentFilter")]
    public static partial void ForwardedAgentRequestRefused(ILogger logger, LogLevel level, SshAgentOperation operation, string fingerprint);

    // The exception's type only, as for forwarding handlers: its message is the application's. Warning, or Debug past PeerLogLimiter's
    // burst: the server's side decides how many requests reach a filter that throws for them.
    [LoggerMessage(EventId = 46, Message = "ForwardAgentFilter failed with {ExceptionType}; the forwarded agent request was refused")]
    public static partial void AgentFilterFailed(ILogger logger, LogLevel level, string exceptionType);

    // The socket path stays out: paths often contain the user name.
    [LoggerMessage(EventId = 51, Level = LogLevel.Information, Message = "Forwarding a local Unix socket to remote port {RemotePort} (0 for a Unix socket on the server)")]
    public static partial void LocalSocketForwardingStarted(ILogger logger, int remotePort);

    [LoggerMessage(EventId = 52, Level = LogLevel.Information, Message = "Forwarding {LocalEndPoint} to a Unix socket on the server")]
    public static partial void ForwardingToSocketStarted(ILogger logger, string localEndPoint);

    [LoggerMessage(EventId = 50, Level = LogLevel.Information, Message = "Connection attempt {Attempt} of {Attempts} failed ({Reason}); trying again in a second (ConnectionAttempts)")]
    public static partial void ConnectionAttemptFailed(ILogger logger, int attempt, int attempts, System.Net.Sockets.SocketError reason);

    [LoggerMessage(EventId = 53, Level = LogLevel.Debug, Message = "The socket option {Option} could not be set ({Reason}); connecting without it")]
    public static partial void SocketOptionNotSet(ILogger logger, string option, System.Net.Sockets.SocketError reason);

    [LoggerMessage(EventId = 54, Level = LogLevel.Information, Message = "Key {Fingerprint} was not added to the agent: AddKeysToAgent ask, and it was not confirmed (declined, no ConfirmAddKeyToAgent, or BatchMode)")]
    public static partial void KeyNotAddedToAgent(ILogger logger, string fingerprint);

    // The directive only, never the host or the user.
    [LoggerMessage(EventId = 60, Level = LogLevel.Warning, Message = "{Directive} leaves no public key signature algorithm that SshSharp can use, so no key is offered; the other authentication methods are still tried")]
    public static partial void NoPublicKeyAlgorithm(ILogger logger, string directive);

    [LoggerMessage(EventId = 55, Level = LogLevel.Warning, Message = "A client of the SOCKS proxy on {LocalEndPoint} failed to authenticate ({Reason}); its connection was closed")]
    public static partial void SocksAuthenticationFailed(ILogger logger, string localEndPoint, string reason);

    // Fingerprints and the problem only: a certificate's key id and principals are often host names.
    [LoggerMessage(EventId = 56, Level = LogLevel.Warning, Message = "The host certificate for key {Fingerprint} from the trusted authority {Authority} cannot be used ({Problem}); checking the key as a plain key, as ssh does")]
    public static partial void HostCertificateUnusable(ILogger logger, string fingerprint, string authority, string problem);

    // The fingerprint only, never the host: the warning ssh prints, once per connection.
    [LoggerMessage(EventId = 61, Level = LogLevel.Warning, Message = "The host key has changed to {Fingerprint} and was accepted because StrictHostKeyChecking is no. Someone could be intercepting the connection: password and keyboard-interactive authentication, agent forwarding and port forwarding are disabled on it to avoid man-in-the-middle attacks")]
    public static partial void HostKeyUntrusted(ILogger logger, string fingerprint);

    [LoggerMessage(EventId = 62, Level = LogLevel.Warning, Message = "The forwardings ssh_config names for this host were not started: the host key has changed, and port forwarding is disabled to avoid man-in-the-middle attacks")]
    public static partial void ConfiguredForwardingsDisabled(ILogger logger);

    // At the highest level among the entries it counts (Warning, or Information for refused agent requests only).
    [LoggerMessage(EventId = 63, Message = "{Lowered} more entries the server triggered (refused or failed forwarded connections, unimplemented messages, refused agent requests) were written at Debug level: at most {Burst} a minute are written at their own level")]
    public static partial void PeerTriggeredEntriesLowered(ILogger logger, LogLevel level, int lowered, int burst);

    // The error code only. Debug when the client reset the connection; otherwise Warning, or Debug past PeerLogLimiter's burst.
    [LoggerMessage(EventId = 64, Message = "A connection to a forwarded local port or socket could not be accepted ({Error}); still listening")]
    public static partial void ForwardingAcceptFailed(ILogger logger, LogLevel level, System.Net.Sockets.SocketError error);
}
