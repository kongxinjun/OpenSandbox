// TS/JS side of the SDK differential (see hunt/sdk_diff.py). Uses the built
// SDK in sdks/sandbox/javascript/dist (pnpm -C sdks/sandbox/javascript build).
import { createHash } from "node:crypto";
import { Sandbox, ConnectionConfig } from "../../../sdks/sandbox/javascript/dist/index.js";

const emit = (s, o) => console.log(JSON.stringify({ ...o, s }));
const errInfo = (e) => {
  if (!e) return null;
  if (e.statusCode !== undefined || e.name === "SandboxApiException") {
    return { status: e.statusCode ?? null, code: e.error?.code ?? null, message: !!e.error?.message };
  }
  return { status: null, code: e.error?.code ?? e.name, message: !!(e.error?.message ?? e.message) };
};
const execOut = (ex, e) => {
  const o = { err: errInfo(e) };
  if (!ex) return o;
  o.stdout = ex.logs.stdout.map((m) => m.text).join("");
  o.stderr = ex.logs.stderr.map((m) => m.text).join("");
  if (ex.exitCode !== undefined && ex.exitCode !== null) o.exit = ex.exitCode;
  if (ex.error) o.error_name = ex.error.name;
  return o;
};
const attempt = async (fn) => { try { return [await fn(), null]; } catch (e) { return [null, e]; } };

const connectionConfig = new ConnectionConfig({ domain: process.env.OSB_DOMAIN, protocol: "http", apiKey: process.env.OSB_API_KEY });
const image = process.env.OSB_IMAGE;

let [, e] = await attempt(() => Sandbox.create({ connectionConfig, image, timeoutSeconds: 1, skipHealthCheck: true }));
emit("create_invalid_timeout", { err: errInfo(e) });

let sb;
[sb, e] = await attempt(() => Sandbox.create({
  connectionConfig, image, entrypoint: ["sh", "-c", "sleep 3600"], timeoutSeconds: 600,
  metadata: { hunt: "sdkdiff", lang: "ts" }, env: { HUNT_ENV: "a b=c" },
}));
emit("create", { err: errInfo(e) });
if (!sb) process.exit(0);
try {
  let [info, e2] = await attempt(() => sb.getInfo());
  emit("get_info", { err: errInfo(e2), state: info?.status?.state, meta_hunt: info?.metadata?.hunt });

  let r = await attempt(() => sb.commands.run("printf 'a\\nb\\r\\nc'; printf 'e1\\n' >&2; exit 3"));
  emit("run_exit3", execOut(...r));
  r = await attempt(() => sb.commands.run(`echo "$HUNT_ENV"; printf 'x%.0s' $(seq 1 70000) | wc -c`));
  emit("run_env_and_count", execOut(...r));
  r = await attempt(() => sb.commands.run("sleep 5; echo late", { timeoutSeconds: 1 }));
  emit("run_timeout", execOut(...r));
  r = await attempt(() => sb.commands.run("pwd", { workingDirectory: "/does/not/exist" }));
  emit("run_bad_cwd", execOut(...r));
  r = await attempt(() => sb.commands.run('echo "$A|$B"', { envs: { A: "1 2", B: "$HOME" } }));
  emit("run_envs", execOut(...r));

  const payload = Buffer.concat([Buffer.from([...Array(256).keys()]), Buffer.from("ünï\r\n")]);
  const sum = createHash("sha256").update(payload).digest("hex");
  const path = "/tmp/sdkdiff dir/ä x.bin";
  const o = {};
  [, e] = await attempt(() => sb.files.writeFiles([{ path, data: new Uint8Array(payload), mode: 600 }]));
  o.upload_err = errInfo(e);
  const [got, de] = await attempt(() => sb.files.readBytes(path));
  if (got) { o.roundtrip = createHash("sha256").update(Buffer.from(got)).digest("hex") === sum; o.len = got.length; }
  else o.download_err = errInfo(de);
  const [st] = await attempt(() => sb.commands.run(`stat -c %a '${path}'`));
  o.mode = st ? st.logs.stdout.map((m) => m.text).join("").trim() : null;
  emit("file_roundtrip", o);

  [, e] = await attempt(() => sb.files.readBytes("/tmp/definitely-missing"));
  emit("download_missing", { err: errInfo(e) });
  [, e] = await attempt(() => sb.renew(1200));
  emit("renew", { err: errInfo(e) });
  [, e] = await attempt(() => Sandbox.connect({ connectionConfig, sandboxId: "00000000-0000-0000-0000-000000000000", skipHealthCheck: true }));
  emit("connect_missing", { err: errInfo(e) });
  [, e] = await attempt(() => sb.kill());
  emit("kill", { err: errInfo(e) });
  [, e] = await attempt(() => sb.getInfo());
  emit("get_after_kill", { err: errInfo(e) });
} finally {
  await attempt(() => sb.kill());
}
