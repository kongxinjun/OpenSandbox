// Same scenarios as hunt/sdk_diff/py/run.py, one normalized JSON object per line.
import com.alibaba.opensandbox.sandbox.Sandbox
import com.alibaba.opensandbox.sandbox.config.ConnectionConfig
import com.alibaba.opensandbox.sandbox.domain.exceptions.SandboxApiException
import com.alibaba.opensandbox.sandbox.domain.exceptions.SandboxException
import com.alibaba.opensandbox.sandbox.domain.models.execd.executions.Execution
import com.alibaba.opensandbox.sandbox.domain.models.execd.executions.RunCommandRequest
import com.alibaba.opensandbox.sandbox.domain.models.execd.filesystem.WriteEntry
import java.security.MessageDigest
import java.time.Duration

fun q(v: Any?): String = when (v) {
    null -> "null"
    is Boolean, is Number -> v.toString()
    is Map<*, *> -> v.entries.joinToString(",", "{", "}") { "\"${it.key}\":${q(it.value)}" }
    else -> "\"" + v.toString().replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r") + "\""
}

fun emit(s: String, o: Map<String, Any?>) = println(q(o + ("s" to s)))

fun errInfo(e: Throwable?): Map<String, Any?>? = when (e) {
    null -> null
    is SandboxApiException -> mapOf("status" to e.statusCode, "code" to e.error.code, "message" to !e.error.message.isNullOrEmpty())
    is SandboxException -> mapOf("status" to null, "code" to e.error.code, "message" to !e.error.message.isNullOrEmpty())
    else -> mapOf("status" to null, "code" to e.javaClass.simpleName, "message" to !e.message.isNullOrEmpty())
}

fun <T> attempt(f: () -> T): Pair<T?, Throwable?> = try { f() to null } catch (e: Throwable) { null to e }

fun execOut(r: Pair<Execution?, Throwable?>): Map<String, Any?> {
    val (ex, e) = r
    val o = mutableMapOf<String, Any?>("err" to errInfo(e))
    if (ex == null) return o
    o["stdout"] = ex.logs.stdout.joinToString("") { it.text }
    o["stderr"] = ex.logs.stderr.joinToString("") { it.text }
    ex.exitCode?.let { o["exit"] = it }
    ex.error?.let { o["error_name"] = it.name }
    return o
}

fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

fun main() {
    val cfg = ConnectionConfig.builder().domain(System.getenv("OSB_DOMAIN")).apiKey(System.getenv("OSB_API_KEY")).protocol("http").build()
    val image = System.getenv("OSB_IMAGE")
    val (_, e0) = attempt { Sandbox.builder().connectionConfig(cfg).image(image).timeout(Duration.ofSeconds(1)).skipHealthCheck().build() }
    emit("create_invalid_timeout", mapOf("err" to errInfo(e0)))
    val (sb, e1) = attempt {
        Sandbox.builder().connectionConfig(cfg).image(image).entrypoint("sh", "-c", "sleep 3600")
            .timeout(Duration.ofSeconds(600)).metadata(mapOf("hunt" to "sdkdiff", "lang" to "kotlin"))
            .env(mapOf("HUNT_ENV" to "a b=c")).build()
    }
    emit("create", mapOf("err" to errInfo(e1)))
    if (sb == null) return
    try {
        val (info, e2) = attempt { sb.getInfo() }
        emit("get_info", mapOf("err" to errInfo(e2), "state" to info?.status?.state, "meta_hunt" to info?.metadata?.get("hunt")))
        emit("run_exit3", execOut(attempt { sb.commands().run("printf 'a\\nb\\r\\nc'; printf 'e1\\n' >&2; exit 3") }))
        emit("run_env_and_count", execOut(attempt { sb.commands().run("echo \"\$HUNT_ENV\"; printf 'x%.0s' \$(seq 1 70000) | wc -c") }))
        emit("run_timeout", execOut(attempt { sb.commands().run(RunCommandRequest.builder().command("sleep 5; echo late").timeout(Duration.ofSeconds(1)).build()) }))
        emit("run_bad_cwd", execOut(attempt { sb.commands().run(RunCommandRequest.builder().command("pwd").workingDirectory("/does/not/exist").build()) }))
        emit("run_envs", execOut(attempt { sb.commands().run(RunCommandRequest.builder().command("echo \"\$A|\$B\"").envs(mapOf("A" to "1 2", "B" to "\$HOME")).build()) }))
        val payload = ByteArray(256) { it.toByte() } + "ünï\r\n".toByteArray()
        val path = "/tmp/sdkdiff dir/ä x.bin"
        val o = mutableMapOf<String, Any?>()
        val (_, ue) = attempt { sb.files().write(listOf(WriteEntry.builder().path(path).data(payload).mode(600).build())) }
        o["upload_err"] = errInfo(ue)
        val (got, de) = attempt { sb.files().readByteArray(path) }
        if (got != null) { o["roundtrip"] = sha(got) == sha(payload); o["len"] = got.size } else o["download_err"] = errInfo(de)
        val (st, _) = attempt { sb.commands().run("stat -c %a '$path'") }
        o["mode"] = st?.logs?.stdout?.joinToString("") { it.text }?.trim()
        emit("file_roundtrip", o)
        emit("download_missing", mapOf("err" to errInfo(attempt { sb.files().readByteArray("/tmp/definitely-missing") }.second)))
        emit("renew", mapOf("err" to errInfo(attempt { sb.renew(Duration.ofSeconds(1200)) }.second)))
        emit("connect_missing", mapOf("err" to errInfo(attempt {
            Sandbox.connector().sandboxId("00000000-0000-0000-0000-000000000000").connectionConfig(cfg).skipHealthCheck().connect()
        }.second)))
        emit("kill", mapOf("err" to errInfo(attempt { sb.kill() }.second)))
        emit("get_after_kill", mapOf("err" to errInfo(attempt { sb.getInfo() }.second)))
    } finally {
        attempt { sb.kill() }
        System.exit(0)
    }
}
