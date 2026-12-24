package omb;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import javax.tools.*;

/**
 * Live Programmable Scripting Engine for OhMyBinary:
 *  - Mode 1: In-process Java 25 scripting via {@link ToolProvider#getSystemJavaCompiler()},
 *    pure in-memory bytecode compilation/loading, automatic snippet wrapping, and bounded timeout execution.
 *  - Mode 2: Local Python 3 bridge backed by an ephemeral loopback-only authenticated HTTP JSON server.
 */
final class ScriptRunner {
    private static final AtomicLong SCRIPT_SEQ = new AtomicLong();
    private static final SecureRandom RNG = new SecureRandom();
    private static final int MAX_OUTPUT_CHARS = 2 * 1024 * 1024;
    private static final int DEFAULT_TIMEOUT_SECONDS = 15;
    private static final int MAX_TIMEOUT_SECONDS = 300;
    private static final Pattern IMPORT_LINE = Pattern.compile("^\\s*import\\s+(?:static\\s+)?[A-Za-z0-9_.*]+\\s*;\\s*$");
    private static final Pattern PACKAGE_LINE = Pattern.compile("^\\s*package\\s+[A-Za-z0-9_.]+\\s*;\\s*$");
    private static final Pattern RUN_METHOD_DECL = Pattern.compile(
        "(?s).*\\bvoid\\s+run\\s*\\(\\s*(?:omb\\.)?OmbApi\\s+\\w+\\s*,\\s*(?:java\\.io\\.)?PrintWriter\\s+\\w+\\s*\\).*");
    private static final Pattern STATIC_RUN_DECL = Pattern.compile(
        "(?s).*\\bstatic\\s+void\\s+run\\s*\\(\\s*(?:omb\\.)?OmbApi\\s+\\w+\\s*,\\s*(?:java\\.io\\.)?PrintWriter\\s+\\w+\\s*\\).*");

    record RunResult(boolean ok, String language, String output, String error, long elapsedMs) {}

    private ScriptRunner() {}

    static RunResult runJava(Analysis data, String userCode, int timeoutSeconds) {
        long t0 = System.nanoTime();
        if (data == null) {
            return new RunResult(false, "java", "", "No binary Analysis loaded.", 0L);
        }
        if (userCode == null || userCode.isBlank()) {
            return new RunResult(false, "java", "", "Script is empty.", 0L);
        }
        int timeout = normalizeTimeout(timeoutSeconds);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            return new RunResult(false, "java", "",
                "System JavaCompiler unavailable (requires a JDK runtime rather than a JRE-only image).",
                elapsedMs(t0));
        }

        String simpleName = "OmbUserScript_" + SCRIPT_SEQ.incrementAndGet();
        String fullName = "omb.scripts." + simpleName;
        WrappedSource wrapped = wrapJavaSource(simpleName, userCode);

        Map<String, byte[]> compiled = new ConcurrentHashMap<>();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        List<String> options = List.of("-proc:none", "-classpath", buildClasspath());

        boolean compiledOk;
        try (StandardJavaFileManager stdFm = compiler.getStandardFileManager(diagnostics, Locale.ROOT, StandardCharsets.UTF_8);
             JavaFileManager memFm = new InMemoryFileManager(stdFm, compiled)) {
            var srcObj = new InMemorySourceFile(fullName, wrapped.source());
            var task = compiler.getTask(null, memFm, diagnostics, options, null, List.of(srcObj));
            compiledOk = Boolean.TRUE.equals(task.call());
        } catch (IOException ex) {
            return new RunResult(false, "java", "", "Compiler I/O error: " + ex.getMessage(), elapsedMs(t0));
        }

        if (!compiledOk) {
            return new RunResult(false, "java", "", formatDiagnostics(diagnostics, wrapped.headerLines()), elapsedMs(t0));
        }

        var loader = new InMemoryClassLoader(ScriptRunner.class.getClassLoader(), compiled);
        var outBuf = new BoundedStringWriter(MAX_OUTPUT_CHARS);
        var pw = new PrintWriter(outBuf, true);
        OmbApi api = OmbApi.wrap(data);

        ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
            Thread th = new Thread(r, "omb-java-script-" + simpleName);
            th.setDaemon(true);
            return th;
        });

        try {
            Future<?> future = exec.submit(() -> {
                Class<?> cls = loader.loadClass(fullName);
                var method = cls.getMethod("__invoke", OmbApi.class, PrintWriter.class);
                method.invoke(null, api, pw);
                pw.flush();
                return null;
            });
            future.get(timeout, TimeUnit.SECONDS);
            return new RunResult(true, "java", outBuf.snapshot(), "", elapsedMs(t0));
        } catch (TimeoutException ex) {
            outBuf.cancel();
            exec.shutdownNow();
            return new RunResult(false, "java", outBuf.snapshot(),
                "Java script timed out after " + timeout + "s.", elapsedMs(t0));
        } catch (ExecutionException ex) {
            Throwable cause = unwrapCause(ex.getCause());
            return new RunResult(false, "java", outBuf.snapshot(), formatRuntimeError(cause, fullName, wrapped.headerLines()), elapsedMs(t0));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            outBuf.cancel();
            exec.shutdownNow();
            return new RunResult(false, "java", outBuf.snapshot(), "Java script execution interrupted.", elapsedMs(t0));
        } finally {
            exec.shutdownNow();
        }
    }

    static RunResult runPython(Analysis data, String pythonCode, int timeoutSeconds) {
        long t0 = System.nanoTime();
        if (data == null) {
            return new RunResult(false, "python", "", "No binary Analysis loaded.", 0L);
        }
        if (pythonCode == null || pythonCode.isBlank()) {
            return new RunResult(false, "python", "", "Python script is empty.", 0L);
        }
        int timeout = normalizeTimeout(timeoutSeconds);

        List<String> pyCmd = discoverPython3();
        if (pyCmd == null) {
            return new RunResult(false, "python", "",
                "Python 3 not found on PATH (use the built-in zero-dependency Java 25 Script mode, or install Python 3.9+).",
                elapsedMs(t0));
        }

        byte[] tokenBytes = new byte[24];
        RNG.nextBytes(tokenBytes);
        String token = HexFormat.of().formatHex(tokenBytes);

        HttpServer server = null;
        ExecutorService httpExec = null;
        ExecutorService ioExec = null;
        Process proc = null;

        try {
            OmbApi api = OmbApi.wrap(data);
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            httpExec = Executors.newFixedThreadPool(2, r -> {
                Thread th = new Thread(r, "omb-py-bridge-http");
                th.setDaemon(true);
                return th;
            });
            server.setExecutor(httpExec);
            registerBridgeEndpoints(server, api, token);
            server.start();
            int port = server.getAddress().getPort();

            String fullScript = pythonClientPreamble() + "\n" + pythonCode + "\n";
            List<String> cmd = new ArrayList<>(pyCmd);
            // Always feed script via UTF-8 stdin (`-u -`) to avoid Windows `py -3` launcher quote-stripping
            // and 32 KiB CreateProcess command-line limits.
            cmd.add("-u");
            cmd.add("-");

            var pb = new ProcessBuilder(cmd);
            pb.environment().put("OMB_BRIDGE_PORT", Integer.toString(port));
            pb.environment().put("OMB_BRIDGE_TOKEN", token);
            pb.environment().put("PYTHONIOENCODING", "utf-8");
            pb.environment().put("PYTHONUTF8", "1");

            proc = pb.start();
            try (OutputStream os = proc.getOutputStream()) {
                os.write(fullScript.getBytes(StandardCharsets.UTF_8));
            }

            ioExec = Executors.newFixedThreadPool(2, r -> {
                Thread th = new Thread(r, "omb-py-io");
                th.setDaemon(true);
                return th;
            });
            Process pRef = proc;
            Future<String> stdoutFut = ioExec.submit(() -> readBounded(pRef.getInputStream(), MAX_OUTPUT_CHARS));
            Future<String> stderrFut = ioExec.submit(() -> readBounded(pRef.getErrorStream(), MAX_OUTPUT_CHARS));

            boolean finished = proc.waitFor(timeout, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                proc.waitFor(2, TimeUnit.SECONDS);
                String partialOut = safeFutureGet(stdoutFut);
                return new RunResult(false, "python", partialOut,
                    "Python script timed out after " + timeout + "s.", elapsedMs(t0));
            }

            String stdout = safeFutureGet(stdoutFut);
            String stderr = safeFutureGet(stderrFut);
            int code = proc.exitValue();
            return new RunResult(code == 0, "python", stdout,
                code == 0 ? stderr : (stderr.isBlank() ? "Python exited with code " + code : stderr),
                elapsedMs(t0));
        } catch (IOException ex) {
            return new RunResult(false, "python", "", "Python bridge error: " + ex.getMessage(), elapsedMs(t0));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (proc != null) proc.destroyForcibly();
            return new RunResult(false, "python", "", "Python execution interrupted.", elapsedMs(t0));
        } finally {
            if (proc != null && proc.isAlive()) proc.destroyForcibly();
            if (server != null) server.stop(0);
            if (httpExec != null) httpExec.shutdownNow();
            if (ioExec != null) ioExec.shutdownNow();
        }
    }

    static String defaultJavaTemplate() {
        return """
            // OhMyBinary Java 25 Live Script (in-process, zero dependencies)
            // Available: `omb` (OmbApi), `out` (PrintWriter), `println(...)`, `printf(...)`
            println("Binary: " + omb.fileName() + " (" + omb.architecture() + " " + omb.bits() + "-bit)");
            println("ImageBase: 0x" + Long.toHexString(omb.imageBase()) + "  Entry: 0x" + Long.toHexString(omb.entryRva()));
            var funcs = omb.functions();
            println("Total functions: " + funcs.size());
            int shown = 0;
            for (long fn : funcs) {
                String name = omb.nameOf(fn);
                int callers = omb.xrefsTo(fn).size();
                printf("  0x%08X  %-28s  xrefs=%d%n", fn, name, callers);
                if (++shown >= 15) break;
            }
            """;
    }

    static String defaultPythonTemplate() {
        return """
            # OhMyBinary Python 3 Bridge Script
            # Available: `omb` client connected over loopback with per-run bearer token
            info = omb.info()
            print(f"Binary: {info['fileName']} ({info['architecture']} {info['bits']}-bit)")
            funcs = omb.functions()
            print(f"Total functions: {len(funcs)}")
            for fn in funcs[:15]:
                name = omb.name_of(fn)
                xrefs = omb.xrefs_to(fn)
                print(f"  0x{fn:08X}  {name:<28}  xrefs={len(xrefs)}")
            """;
    }

    // ---- Java source wrapping & compilation helpers ----

    private record WrappedSource(String source, int headerLines) {}

    private static WrappedSource wrapJavaSource(String className, String userCode) {
        String[] rawLines = userCode.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        List<String> userImports = new ArrayList<>();
        List<String> bodyLines = new ArrayList<>();
        boolean inPreamble = true;
        for (String line : rawLines) {
            if (inPreamble) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("//")) {
                    bodyLines.add(line);
                    continue;
                }
                if (PACKAGE_LINE.matcher(line).matches()) {
                    continue;
                }
                if (IMPORT_LINE.matcher(line).matches()) {
                    userImports.add(trimmed);
                    continue;
                }
                inPreamble = false;
            }
            bodyLines.add(line);
        }
        String body = String.join("\n", bodyLines);
        boolean hasRunMethod = RUN_METHOD_DECL.matcher(body).matches();
        boolean hasStaticRun = STATIC_RUN_DECL.matcher(body).matches();

        var sb = new StringBuilder();
        sb.append("package omb.scripts;\n");
        sb.append("import omb.OmbApi;\n");
        sb.append("import java.io.*;\n");
        sb.append("import java.nio.file.*;\n");
        sb.append("import java.util.*;\n");
        sb.append("import java.util.stream.*;\n");
        for (String imp : userImports) sb.append(imp).append('\n');

        sb.append("public final class ").append(className).append(" {\n");
        if (hasRunMethod) {
            sb.append("    private static final ThreadLocal<PrintWriter> __OUT = new ThreadLocal<>();\n");
            sb.append("    static void println(Object s) { __OUT.get().println(s); }\n");
            sb.append("    static void println() { __OUT.get().println(); }\n");
            sb.append("    static void print(Object s) { __OUT.get().print(s); }\n");
            sb.append("    static void printf(String fmt, Object... a) { __OUT.get().printf(fmt, a); }\n");
            sb.append("    public static void __invoke(OmbApi omb, PrintWriter out) throws Exception {\n");
            sb.append("        __OUT.set(out);\n");
            sb.append("        try {\n");
            if (hasStaticRun) sb.append("            run(omb, out);\n");
            else sb.append("            new ").append(className).append("().run(omb, out);\n");
            sb.append("        } finally {\n");
            sb.append("            __OUT.remove();\n");
            sb.append("        }\n");
            sb.append("    }\n");
            int headerLines = countLines(sb);
            sb.append(body).append('\n');
            sb.append("}\n");
            return new WrappedSource(sb.toString(), headerLines);
        } else {
            sb.append("    private final PrintWriter out;\n");
            sb.append("    public ").append(className).append("(PrintWriter out) { this.out = out; }\n");
            sb.append("    void println(Object s) { out.println(s); }\n");
            sb.append("    void println() { out.println(); }\n");
            sb.append("    void print(Object s) { out.print(s); }\n");
            sb.append("    void printf(String fmt, Object... a) { out.printf(fmt, a); }\n");
            sb.append("    public static void __invoke(OmbApi omb, PrintWriter out) throws Exception {\n");
            sb.append("        new ").append(className).append("(out).__exec(omb);\n");
            sb.append("    }\n");
            sb.append("    private void __exec(OmbApi omb) throws Exception {\n");
            int headerLines = countLines(sb);
            sb.append(body).append('\n');
            sb.append("    }\n");
            sb.append("}\n");
            return new WrappedSource(sb.toString(), headerLines);
        }
    }

    private static int countLines(CharSequence cs) {
        int lines = 0;
        for (int i = 0; i < cs.length(); i++) if (cs.charAt(i) == '\n') lines++;
        return lines;
    }

    private static String buildClasspath() {
        LinkedHashSet<String> entries = new LinkedHashSet<>();
        addCodeSource(entries, ScriptRunner.class);
        addCodeSource(entries, OmbApi.class);
        String sysCp = System.getProperty("java.class.path", "");
        if (!sysCp.isBlank()) {
            for (String part : sysCp.split(Pattern.quote(File.pathSeparator))) {
                if (!part.isBlank()) entries.add(part);
            }
        }
        return String.join(File.pathSeparator, entries);
    }

    private static void addCodeSource(Set<String> entries, Class<?> cls) {
        try {
            CodeSource cs = cls.getProtectionDomain() != null ? cls.getProtectionDomain().getCodeSource() : null;
            if (cs != null && cs.getLocation() != null) {
                entries.add(Path.of(cs.getLocation().toURI()).toAbsolutePath().toString());
            }
        } catch (Exception ignored) {}
    }

    private static String formatDiagnostics(DiagnosticCollector<JavaFileObject> diagnostics, int headerLines) {
        var sb = new StringBuilder("Compilation failed:\n");
        for (var d : diagnostics.getDiagnostics()) {
            if (d.getKind() != Diagnostic.Kind.ERROR) continue;
            long rawLine = d.getLineNumber();
            long userLine = rawLine > 0 ? Math.max(1L, rawLine - headerLines) : 0L;
            if (userLine > 0) {
                sb.append("  Line %d, Col %d: %s\n".formatted(userLine, Math.max(1L, d.getColumnNumber()), d.getMessage(Locale.ROOT)));
            } else {
                sb.append("  %s\n".formatted(d.getMessage(Locale.ROOT)));
            }
        }
        return sb.toString().stripTrailing();
    }

    private static Throwable unwrapCause(Throwable t) {
        Throwable cur = t;
        while (cur instanceof InvocationTargetException ite && ite.getTargetException() != null) {
            cur = ite.getTargetException();
        }
        return cur != null ? cur : new RuntimeException("Unknown script failure");
    }

    private static String formatRuntimeError(Throwable cause, String scriptClass, int headerLines) {
        var sb = new StringBuilder();
        sb.append(cause.getClass().getSimpleName());
        if (cause.getMessage() != null && !cause.getMessage().isBlank()) {
            sb.append(": ").append(cause.getMessage());
        }
        for (var frame : cause.getStackTrace()) {
            if (frame.getClassName().startsWith(scriptClass) && !"__invoke".equals(frame.getMethodName())) {
                int line = frame.getLineNumber() > headerLines ? frame.getLineNumber() - headerLines : frame.getLineNumber();
                sb.append("\n  at script line ").append(Math.max(1, line));
            }
        }
        return sb.toString();
    }

    private static final class InMemorySourceFile extends SimpleJavaFileObject {
        private final String code;

        InMemorySourceFile(String className, String code) {
            super(URI.create("string:///" + className.replace('.', '/') + Kind.SOURCE.extension), Kind.SOURCE);
            this.code = code;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return code;
        }
    }

    private static final class InMemoryClassFile extends SimpleJavaFileObject {
        private final String className;
        private final Map<String, byte[]> store;

        InMemoryClassFile(String className, Map<String, byte[]> store) {
            super(URI.create("mem:///" + className.replace('.', '/') + Kind.CLASS.extension), Kind.CLASS);
            this.className = className;
            this.store = store;
        }

        @Override
        public OutputStream openOutputStream() {
            return new ByteArrayOutputStream() {
                @Override
                public void close() throws IOException {
                    super.close();
                    store.put(className, toByteArray());
                }
            };
        }
    }

    private static final class InMemoryFileManager extends ForwardingJavaFileManager<StandardJavaFileManager> {
        private final Map<String, byte[]> store;

        InMemoryFileManager(StandardJavaFileManager delegate, Map<String, byte[]> store) {
            super(delegate);
            this.store = store;
        }

        @Override
        public JavaFileObject getJavaFileForOutput(Location location, String className,
                                                   JavaFileObject.Kind kind, FileObject sibling) throws IOException {
            if (kind == JavaFileObject.Kind.CLASS) {
                return new InMemoryClassFile(className, store);
            }
            return super.getJavaFileForOutput(location, className, kind, sibling);
        }
    }

    private static final class InMemoryClassLoader extends ClassLoader {
        private final Map<String, byte[]> classes;

        InMemoryClassLoader(ClassLoader parent, Map<String, byte[]> classes) {
            super(parent);
            this.classes = classes;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes = classes.get(name);
            if (bytes != null) {
                return defineClass(name, bytes, 0, bytes.length);
            }
            return super.findClass(name);
        }
    }

    private static final class BoundedStringWriter extends Writer {
        private final StringBuilder sb = new StringBuilder();
        private final int maxChars;
        private volatile boolean cancelled;
        private boolean truncated;

        BoundedStringWriter(int maxChars) {
            this.maxChars = maxChars;
        }

        void cancel() {
            cancelled = true;
        }

        @Override
        public void write(char[] cbuf, int off, int len) throws IOException {
            if (cancelled || Thread.currentThread().isInterrupted()) {
                throw new IOException("Script execution cancelled");
            }
            synchronized (sb) {
                int avail = maxChars - sb.length();
                if (avail <= 0) {
                    if (!truncated) {
                        truncated = true;
                        sb.append("\n[output truncated at ").append(maxChars).append(" chars]\n");
                    }
                    return;
                }
                sb.append(cbuf, off, Math.min(len, avail));
            }
        }

        @Override public void flush() {}
        @Override public void close() {}

        String snapshot() {
            synchronized (sb) {
                return sb.toString();
            }
        }
    }

    // ---- Python 3 discovery & HTTP bridge helpers ----

    static List<String> discoverPython3() {
        List<List<String>> candidates = List.of(
            List.of("python3"),
            List.of("python"),
            List.of("py", "-3")
        );
        for (var cmd : candidates) {
            if (isValidPython3(cmd)) return cmd;
        }
        return null;
    }

    private static boolean isValidPython3(List<String> baseCmd) {
        List<String> probe = new ArrayList<>(baseCmd);
        probe.add("--version");
        Process proc = null;
        try {
            var pb = new ProcessBuilder(probe);
            pb.redirectErrorStream(true);
            proc = pb.start();
            proc.getOutputStream().close();
            String out = readBounded(proc.getInputStream(), 256).trim();
            boolean done = proc.waitFor(3, TimeUnit.SECONDS);
            if (!done) {
                proc.destroyForcibly();
                return false;
            }
            return proc.exitValue() == 0 && out.startsWith("Python 3.");
        } catch (Exception ex) {
            return false;
        } finally {
            if (proc != null && proc.isAlive()) proc.destroyForcibly();
        }
    }

    private static void registerBridgeEndpoints(HttpServer server, OmbApi api, String token) {
        byte[] expectedToken = token.getBytes(StandardCharsets.UTF_8);

        server.createContext("/info", ex -> handleBridge(ex, expectedToken, () ->
            "{\"fileName\":" + jsonStr(api.fileName())
            + ",\"sha256\":" + jsonStr(api.sha256())
            + ",\"imageBase\":" + api.imageBase()
            + ",\"entryRva\":" + api.entryRva()
            + ",\"bits\":" + api.bits()
            + ",\"architecture\":" + jsonStr(api.architecture())
            + ",\"functionCount\":" + api.functions().size() + "}"));

        server.createContext("/functions", ex -> handleBridge(ex, expectedToken, () -> jsonLongArray(api.functions())));

        server.createContext("/name", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            long rva = parseRvaParam(q.get("rva"));
            return "{\"rva\":" + rva + ",\"name\":" + jsonStr(api.nameOf(rva)) + "}";
        }));

        server.createContext("/rename", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> p = readParams(ex);
            long rva = parseRvaParam(p.get("rva"));
            String name = p.getOrDefault("name", "");
            api.rename(rva, name);
            return "{\"ok\":true,\"rva\":" + rva + ",\"name\":" + jsonStr(api.nameOf(rva)) + "}";
        }));

        server.createContext("/comment", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> p = readParams(ex);
            long rva = parseRvaParam(p.get("rva"));
            String text = p.getOrDefault("text", "");
            api.comment(rva, text);
            return "{\"ok\":true,\"rva\":" + rva + "}";
        }));

        server.createContext("/decompile", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            long rva = parseRvaParam(q.get("rva"));
            return "{\"rva\":" + rva + ",\"code\":" + jsonStr(api.decompile(rva)) + "}";
        }));

        server.createContext("/xrefs", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            long rva = parseRvaParam(q.get("rva"));
            return jsonLongArray(api.xrefsTo(rva));
        }));

        server.createContext("/aob", ex -> handleBridge(ex, expectedToken, () -> {
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            String pattern = q.get("pattern");
            if (pattern == null || pattern.isBlank()) throw new IllegalArgumentException("Missing 'pattern' parameter");
            return jsonLongArray(api.searchAob(pattern));
        }));
    }

    @FunctionalInterface
    private interface BridgeAction {
        String run() throws Exception;
    }

    private static void handleBridge(HttpExchange ex, byte[] expectedToken, BridgeAction action) throws IOException {
        try {
            String got = ex.getRequestHeaders().getFirst("X-OMB-Token");
            byte[] gotBytes = got == null ? new byte[0] : got.getBytes(StandardCharsets.UTF_8);
            if (!MessageDigest.isEqual(expectedToken, gotBytes)) {
                sendJson(ex, 403, "{\"error\":\"Forbidden\"}");
                return;
            }
            String body = action.run();
            sendJson(ex, 200, body);
        } catch (IllegalArgumentException bad) {
            sendJson(ex, 400, "{\"error\":" + jsonStr(bad.getMessage() != null ? bad.getMessage() : "Bad request") + "}");
        } catch (Exception err) {
            sendJson(ex, 500, "{\"error\":" + jsonStr(err.getMessage() != null ? err.getMessage() : err.toString()) + "}");
        } finally {
            ex.close();
        }
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static Map<String, String> readParams(HttpExchange ex) throws IOException {
        Map<String, String> out = new LinkedHashMap<>(parseQuery(ex.getRequestURI().getRawQuery()));
        String body = readBounded(ex.getRequestBody(), 65_536).trim();
        if (!body.isEmpty()) {
            if (body.startsWith("{")) parseFlatJsonObject(body, out);
            else out.putAll(parseQuery(body));
        }
        return out;
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> map = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return map;
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0) continue;
            String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
            String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            map.put(k, v);
        }
        return map;
    }

    private static void parseFlatJsonObject(String json, Map<String, String> out) {
        int i = 0, n = json.length();
        while (i < n && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= n || json.charAt(i) != '{') throw new IllegalArgumentException("Expected JSON object");
        i++;
        while (i < n) {
            while (i < n && Character.isWhitespace(json.charAt(i))) i++;
            if (i < n && json.charAt(i) == '}') return;
            int[] next = {i};
            String key = readJsonString(json, next);
            i = next[0];
            while (i < n && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= n || json.charAt(i) != ':') throw new IllegalArgumentException("Expected ':' in JSON");
            i++;
            while (i < n && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= n) throw new IllegalArgumentException("Unexpected EOF in JSON");
            String val;
            if (json.charAt(i) == '"') {
                next[0] = i;
                val = readJsonString(json, next);
                i = next[0];
            } else {
                int start = i;
                while (i < n && json.charAt(i) != ',' && json.charAt(i) != '}' && !Character.isWhitespace(json.charAt(i))) i++;
                val = json.substring(start, i);
            }
            out.put(key, val);
            while (i < n && Character.isWhitespace(json.charAt(i))) i++;
            if (i < n && json.charAt(i) == ',') { i++; continue; }
            if (i < n && json.charAt(i) == '}') return;
            throw new IllegalArgumentException("Malformed JSON object");
        }
    }

    private static String readJsonString(String s, int[] pos) {
        int i = pos[0];
        if (i >= s.length() || s.charAt(i) != '"') throw new IllegalArgumentException("Expected JSON string");
        i++;
        var sb = new StringBuilder();
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') { pos[0] = i; return sb.toString(); }
            if (c == '\\') {
                if (i >= s.length()) throw new IllegalArgumentException("Invalid JSON escape");
                char e = s.charAt(i++);
                switch (e) {
                    case '"', '\\', '/' -> sb.append(e);
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new IllegalArgumentException("Invalid \\u escape");
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> sb.append(e);
                }
            } else {
                sb.append(c);
            }
        }
        throw new IllegalArgumentException("Unterminated JSON string");
    }

    private static long parseRvaParam(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("Missing 'rva' parameter");
        String s = raw.strip();
        if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseUnsignedLong(s.substring(2), 16);
        return Long.parseLong(s);
    }

    private static String jsonLongArray(List<Long> values) {
        var sb = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(values.get(i));
        }
        sb.append(']');
        return sb.toString();
    }

    private static String jsonStr(String s) {
        if (s == null) return "null";
        var sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append("\\u%04x".formatted((int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String pythonClientPreamble() {
        return """
            import json as _json, os as _os, urllib.parse as _up, urllib.request as _ur, urllib.error as _ue
            class _OmbClient:
                def __init__(self):
                    self._base = f"http://127.0.0.1:{_os.environ['OMB_BRIDGE_PORT']}"
                    self._token = _os.environ['OMB_BRIDGE_TOKEN']
                def _req(self, path, payload=None):
                    headers = {'X-OMB-Token': self._token}
                    data = None
                    if payload is not None:
                        data = _json.dumps(payload).encode('utf-8')
                        headers['Content-Type'] = 'application/json'
                    req = _ur.Request(self._base + path, data=data, headers=headers)
                    try:
                        with _ur.urlopen(req, timeout=30) as resp:
                            return _json.loads(resp.read().decode('utf-8'))
                    except _ue.HTTPError as e:
                        msg = e.read().decode('utf-8', errors='replace')
                        raise RuntimeError(f"OMB bridge HTTP {e.code}: {msg}") from None
                def info(self): return self._req('/info')
                def file_name(self): return self.info()['fileName']
                def sha256(self): return self.info()['sha256']
                def image_base(self): return self.info()['imageBase']
                def entry_rva(self): return self.info()['entryRva']
                def bits(self): return self.info()['bits']
                def architecture(self): return self.info()['architecture']
                def functions(self): return self._req('/functions')
                def name_of(self, rva): return self._req(f'/name?rva={int(rva)}')['name']
                def rename(self, rva, name): return self._req('/rename', {'rva': int(rva), 'name': str(name)})
                def comment(self, rva, text): return self._req('/comment', {'rva': int(rva), 'text': str(text)})
                def decompile(self, rva): return self._req(f'/decompile?rva={int(rva)}')['code']
                def xrefs_to(self, rva): return self._req(f'/xrefs?rva={int(rva)}')
                def search_aob(self, pattern): return self._req('/aob?pattern=' + _up.quote(str(pattern)))
            omb = _OmbClient()
            """;
    }

    private static String readBounded(InputStream in, int maxChars) throws IOException {
        try (var reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            var sb = new StringBuilder();
            char[] buf = new char[4096];
            int n;
            boolean truncated = false;
            while ((n = reader.read(buf)) != -1) {
                if (sb.length() < maxChars) {
                    int take = Math.min(n, maxChars - sb.length());
                    sb.append(buf, 0, take);
                    if (take < n) truncated = true;
                } else {
                    truncated = true;
                }
            }
            if (truncated) sb.append("\n[output truncated at ").append(maxChars).append(" chars]\n");
            return sb.toString();
        }
    }

    private static String safeFutureGet(Future<String> fut) {
        try {
            return fut.get(2, TimeUnit.SECONDS);
        } catch (Exception ex) {
            return "";
        }
    }

    private static int normalizeTimeout(int timeoutSeconds) {
        if (timeoutSeconds <= 0) return DEFAULT_TIMEOUT_SECONDS;
        return Math.min(timeoutSeconds, MAX_TIMEOUT_SECONDS);
    }

    private static long elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }
}
