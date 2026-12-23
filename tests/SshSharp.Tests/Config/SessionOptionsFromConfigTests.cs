using SshSharp.Config;

namespace SshSharp.Tests.Config;

/// <summary><see cref="SshSessionOptions.FromConfig"/> and <see cref="SshHostConfig.RemoteCommand"/> (#522): ssh_config's session settings.</summary>
public class SessionOptionsFromConfigTests
{
    private static SshHostConfig Resolve(string text, string host = "box") =>
        SshConfig.Parse(text).Resolve(host, new SshConfigResolveOptions { LocalUser = "local", HomeDirectory = "/home/local" });

    private static readonly Dictionary<string, string> Local = new(StringComparer.Ordinal)
    {
        ["LANG"] = "en_US.UTF-8",
        ["LC_TIME"] = "C",
        ["lc_lower"] = "x",
        ["API_TOKEN"] = "not-for-the-server",
    };

    [Test]
    [Arguments("", false, false)]
    [Arguments("", true, true)]
    [Arguments(" RequestTTY auto\n", true, true)]
    [Arguments(" RequestTTY no\n", true, false)]
    [Arguments(" RequestTTY yes\n", false, true)]
    [Arguments(" RequestTTY force\n", false, true)]
    public async Task RequestTty_DecidesThePseudoTerminal_AsSshDoes(string line, bool interactive, bool expected)
    {
        var options = SshSessionOptions.FromConfig(Resolve($"Host box\n{line}"), interactive);
        await Assert.That(options.Terminal is not null).IsEqualTo(expected);
    }

    [Test]
    public async Task TheCallersTerminal_IsUsedWhenOneIsWanted()
    {
        var terminal = new SshTerminalOptions { TerminalType = "vt100", Columns = 132, Rows = 50 };
        var options = SshSessionOptions.FromConfig(Resolve("Host box\n RequestTTY yes\n"), interactive: false, terminal: terminal);
        await Assert.That(options.Terminal).IsSameReferenceAs(terminal);
        await Assert.That(SshSessionOptions.FromConfig(Resolve("Host box\n RequestTTY no\n"), true, terminal: terminal).Terminal).IsNull();
    }

    [Test]
    public async Task SetEnv_IsApplied()
    {
        var options = SshSessionOptions.FromConfig(Resolve("Host box\n SetEnv APP_ENV=staging \"GREETING=hello world\"\n"), interactive: false);
        await Assert.That(options.Environment["APP_ENV"]).IsEqualTo("staging");
        await Assert.That(options.Environment["GREETING"]).IsEqualTo("hello world");
        await Assert.That(options.Environment.Count).IsEqualTo(2);
    }

    [Test]
    public async Task SendEnv_SendsNothing_UnlessTheCallerGivesAnEnvironment()
    {
        var config = Resolve("Host box\n SendEnv *\n");
        await Assert.That(SshSessionOptions.FromConfig(config, interactive: true).Environment).IsEmpty();
    }

    [Test]
    public async Task SendEnv_PicksMatchingNames_CaseSensitively_AndSetEnvWins()
    {
        var config = Resolve("Host box\n SendEnv LANG LC_*\n SetEnv LC_TIME=POSIX\n");
        var options = SshSessionOptions.FromConfig(config, interactive: true, sendEnvironmentFrom: Local);
        await Assert.That(options.Environment.Keys.Order(StringComparer.Ordinal)).IsEquivalentTo(new[] { "LANG", "LC_TIME" },
            TUnit.Assertions.Enums.CollectionOrdering.Matching);
        await Assert.That(options.Environment["LANG"]).IsEqualTo("en_US.UTF-8");
        await Assert.That(options.Environment["LC_TIME"]).IsEqualTo("POSIX"); // SetEnv over SendEnv
        await Assert.That(options.Environment.ContainsKey("API_TOKEN")).IsFalse();
        await Assert.That(options.Environment.ContainsKey("lc_lower")).IsFalse();
    }

    [Test]
    public async Task SendEnv_ARemovalPattern_TakesNamesBackOut()
    {
        var config = Resolve("Host box\n SendEnv LANG LC_*\n SendEnv -LC_*\n");
        var options = SshSessionOptions.FromConfig(config, interactive: false, sendEnvironmentFrom: Local);
        await Assert.That(options.Environment.Keys).IsEquivalentTo(new[] { "LANG" });
    }

    [Test]
    [Arguments("", null)]
    [Arguments(" RemoteCommand none\n", null)]
    [Arguments(" RemoteCommand tmux new -A -s %r\n", "tmux new -A -s deploy")]
    [Arguments(" RemoteCommand echo %h %n\n", "echo app.example.com box")]
    public async Task RemoteCommand_IsResolvedWithItsTokens(string line, string? expected)
    {
        var config = Resolve($"Host box\n HostName app.example.com\n User deploy\n{line}");
        await Assert.That(config.RemoteCommand).IsEqualTo(expected);
    }

    [Test]
    public async Task FromConfig_RefusesNull()
    {
        await Assert.That(() => SshSessionOptions.FromConfig(null!, interactive: false)).Throws<ArgumentNullException>();
    }
}
