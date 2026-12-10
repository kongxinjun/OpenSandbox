// C# side of the SDK differential (hunt/sdk_diff.py): same scenarios as py/run.py.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpenSandbox;
using OpenSandbox.Config;
using OpenSandbox.Core;
using OpenSandbox.Models;

static object? ErrInfo(Exception? e) => e switch
{
    null => null,
    SandboxApiException a => new Dictionary<string, object?> { ["status"] = a.StatusCode, ["code"] = a.Error.Code, ["message"] = !string.IsNullOrEmpty(a.Error.Message) },
    SandboxException s => new Dictionary<string, object?> { ["status"] = null, ["code"] = s.Error.Code, ["message"] = !string.IsNullOrEmpty(s.Error.Message) },
    _ => new Dictionary<string, object?> { ["status"] = null, ["code"] = e.GetType().Name, ["message"] = !string.IsNullOrEmpty(e.Message) },
};
static void Emit(string s, Dictionary<string, object?> o) { o["s"] = s; Console.WriteLine(JsonSerializer.Serialize(o)); }
static async Task<(T?, Exception?)> Attempt<T>(Func<Task<T>> f) { try { return (await f(), null); } catch (Exception e) { return (default, e); } }
static async Task<Exception?> AttemptV(Func<Task> f) { try { await f(); return null; } catch (Exception e) { return e; } }
static Dictionary<string, object?> ExecOut((Execution?, Exception?) r)
{
    var (ex, e) = r;
    var o = new Dictionary<string, object?> { ["err"] = ErrInfo(e) };
    if (ex == null) return o;
    o["stdout"] = string.Concat(ex.Logs.Stdout.Select(m => m.Text));
    o["stderr"] = string.Concat(ex.Logs.Stderr.Select(m => m.Text));
    if (ex.ExitCode != null) o["exit"] = ex.ExitCode;
    if (ex.Error != null) o["error_name"] = ex.Error.Name;
    return o;
}

var domain = Environment.GetEnvironmentVariable("OSB_DOMAIN")!;
var cfg = new ConnectionConfig(new ConnectionConfigOptions { Domain = domain, ApiKey = Environment.GetEnvironmentVariable("OSB_API_KEY"), Protocol = ConnectionProtocol.Http, UseServerProxy = Environment.GetEnvironmentVariable("OSB_SERVER_PROXY") == "1" });
var image = Environment.GetEnvironmentVariable("OSB_IMAGE")!;
var (_, e0) = await Attempt(() => Sandbox.CreateAsync(new SandboxCreateOptions { ConnectionConfig = cfg, Image = image, TimeoutSeconds = 1, SkipHealthCheck = true }));
Emit("create_invalid_timeout", new() { ["err"] = ErrInfo(e0) });
var (sb, e1) = await Attempt(() => Sandbox.CreateAsync(new SandboxCreateOptions
{
    ConnectionConfig = cfg, Image = image, Entrypoint = new[] { "sh", "-c", "sleep 3600" }, TimeoutSeconds = 600,
    Metadata = new Dictionary<string, string> { ["hunt"] = "sdkdiff", ["lang"] = "csharp" },
    Env = new Dictionary<string, string> { ["HUNT_ENV"] = "a b=c" },
}));
Emit("create", new() { ["err"] = ErrInfo(e1) });
if (sb == null) return;
try
{
    var (info, e2) = await Attempt(() => sb.GetInfoAsync());
    Emit("get_info", new() { ["err"] = ErrInfo(e2), ["state"] = info?.Status?.State?.ToString(), ["meta_hunt"] = info?.Metadata != null && info.Metadata.TryGetValue("hunt", out var h) ? h : null });
    Emit("run_exit3", ExecOut(await Attempt(() => sb.Commands.RunAsync("printf 'a\\nb\\r\\nc'; printf 'e1\\n' >&2; exit 3"))));
    Emit("run_env_and_count", ExecOut(await Attempt(() => sb.Commands.RunAsync("echo \"$HUNT_ENV\"; printf 'x%.0s' $(seq 1 70000) | wc -c"))));
    Emit("run_timeout", ExecOut(await Attempt(() => sb.Commands.RunAsync("sleep 5; echo late", new RunCommandOptions { TimeoutSeconds = 1 }))));
    Emit("run_bad_cwd", ExecOut(await Attempt(() => sb.Commands.RunAsync("pwd", new RunCommandOptions { WorkingDirectory = "/does/not/exist" }))));
    Emit("run_envs", ExecOut(await Attempt(() => sb.Commands.RunAsync("echo \"$A|$B\"", new RunCommandOptions { Envs = new() { ["A"] = "1 2", ["B"] = "$HOME" } }))));
    var payload = Enumerable.Range(0, 256).Select(i => (byte)i).Concat(Encoding.UTF8.GetBytes("ünï\r\n")).ToArray();
    var path = "/tmp/sdkdiff dir/ä x.bin";
    var o = new Dictionary<string, object?>();
    o["upload_err"] = ErrInfo(await AttemptV(() => sb.Files.WriteFilesAsync(new[] { new WriteEntry { Path = path, Data = payload, Mode = 600 } })));
    var (got, de) = await Attempt(() => sb.Files.ReadBytesAsync(path));
    if (got != null) { o["roundtrip"] = SHA256.HashData(got).SequenceEqual(SHA256.HashData(payload)); o["len"] = got.Length; } else o["download_err"] = ErrInfo(de);
    var (st, _) = await Attempt(() => sb.Commands.RunAsync($"stat -c %a '{path}'"));
    o["mode"] = st == null ? null : string.Concat(st.Logs.Stdout.Select(m => m.Text)).Trim();
    Emit("file_roundtrip", o);
    Emit("download_missing", new() { ["err"] = ErrInfo((await Attempt(() => sb.Files.ReadBytesAsync("/tmp/definitely-missing"))).Item2) });
    Emit("renew", new() { ["err"] = ErrInfo((await Attempt(() => sb.RenewAsync(1200))).Item2) });
    Emit("connect_missing", new() { ["err"] = ErrInfo((await Attempt(() => Sandbox.ConnectAsync(new SandboxConnectOptions { ConnectionConfig = cfg, SandboxId = "00000000-0000-0000-0000-000000000000", SkipHealthCheck = true }))).Item2) });
    Emit("kill", new() { ["err"] = ErrInfo(await AttemptV(() => sb.KillAsync())) });
    Emit("get_after_kill", new() { ["err"] = ErrInfo((await Attempt(() => sb.GetInfoAsync())).Item2) });
}
finally { await AttemptV(() => sb.KillAsync()); }
