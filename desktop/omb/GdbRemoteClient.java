package omb;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;

/**
 * Pure-Java GDB Remote Serial Protocol (RSP) TCP client for remote Linux gdbserver,
 * QEMU user/system VMs, and kernel debugging stubs (`host:port`, zero external dependencies).
 *
 * SECURITY: Dynamic network/remote debugging action — caller MUST confirm via {@link SafetyGuard}.
 */
final class GdbRemoteClient implements AutoCloseable {
    record StopState(int signal, String rawReply, Map<String, Long> regs) {}

    private static final String[] X64_REG_NAMES = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"
    };

    private final Consumer<String> logger;
    private Socket socket;
    private BufferedInputStream in;
    private BufferedOutputStream out;
    private boolean noAckMode;

    GdbRemoteClient(Consumer<String> logger) {
        this.logger = logger == null ? s -> {} : logger;
    }

    boolean isConnected() {
        return socket != null && socket.isConnected() && !socket.isClosed();
    }

    synchronized void connect(String host, int port, int timeoutMs) throws IOException {
        close();
        var s = new Socket();
        s.connect(new InetSocketAddress(host, port), Math.max(500, timeoutMs));
        s.setSoTimeout(Math.max(1000, timeoutMs));
        s.setTcpNoDelay(true);
        this.socket = s;
        this.in = new BufferedInputStream(s.getInputStream());
        this.out = new BufferedOutputStream(s.getOutputStream());
        this.noAckMode = false;
        // Send initial ACK and probe stub capabilities
        out.write('+');
        out.flush();
        String supported = command("qSupported:multiprocess+;swbreak+;hwbreak+");
        logger.accept("[GDB-RSP] Connected to " + host + ":" + port + " (" + supported + ")");
        if (supported.contains("QStartNoAckMode+")) {
            if ("OK".equals(command("QStartNoAckMode"))) {
                noAckMode = true;
            }
        }
    }

    synchronized String queryStopReason() throws IOException {
        return command("?");
    }

    synchronized Map<String, Long> readRegistersX64() throws IOException {
        String hex = command("g");
        return parseX64Registers(hex);
    }

    static Map<String, Long> parseX64Registers(String hex) {
        Map<String, Long> regs = new LinkedHashMap<>();
        if (hex == null || hex.startsWith("E") || hex.length() < 16) return regs;
        int pos = 0;
        for (int i = 0; i < X64_REG_NAMES.length && pos < hex.length(); i++) {
            int width = X64_REG_NAMES[i].equals("eflags") ? 8 : 16; // hex chars (4B or 8B)
            if (pos + width > hex.length()) break;
            regs.put(X64_REG_NAMES[i], parseLittleEndianHex(hex.substring(pos, pos + width)));
            pos += width;
        }
        return regs;
    }

    synchronized byte[] readMemory(long addr, int len) throws IOException {
        int clamped = Math.max(1, Math.min(len, 65536));
        String reply = command("m" + Long.toHexString(addr) + "," + Integer.toHexString(clamped));
        if (reply.startsWith("E")) throw new IOException("GDB memory read failed: " + reply);
        return HexFormat.of().parseHex(reply);
    }

    synchronized void writeMemory(long addr, byte[] data) throws IOException {
        if (data == null || data.length == 0) return;
        String hex = HexFormat.of().formatHex(data);
        String reply = command("M" + Long.toHexString(addr) + "," + Integer.toHexString(data.length) + ":" + hex);
        if (!"OK".equals(reply)) throw new IOException("GDB memory write failed: " + reply);
    }

    /** Set breakpoint/watchpoint: type 0=SW INT3, 1=HW EXEC, 2=HW WRITE, 3=HW READ, 4=HW ACCESS. */
    synchronized void setBreakpoint(int type, long addr, int kindBytes) throws IOException {
        String r = command("Z" + type + "," + Long.toHexString(addr) + "," + Math.max(1, kindBytes));
        if (!"OK".equals(r)) throw new IOException("GDB Z" + type + " failed: " + r);
    }

    synchronized void removeBreakpoint(int type, long addr, int kindBytes) throws IOException {
        String r = command("z" + type + "," + Long.toHexString(addr) + "," + Math.max(1, kindBytes));
        if (!"OK".equals(r)) throw new IOException("GDB z" + type + " failed: " + r);
    }

    synchronized StopState step() throws IOException {
        String stop = command("s");
        return new StopState(parseSignal(stop), stop, readRegistersX64());
    }

    synchronized StopState continueRun() throws IOException {
        String stop = command("c");
        return new StopState(parseSignal(stop), stop, readRegistersX64());
    }

    synchronized void detach() throws IOException {
        if (!isConnected()) return;
        try { command("D"); } finally { close(); }
    }

    synchronized String command(String payload) throws IOException {
        if (!isConnected()) throw new IOException("GDB Remote stub not connected.");
        byte[] pkt = encodePacket(payload);
        for (int attempt = 0; attempt < 3; attempt++) {
            out.write(pkt);
            out.flush();
            if (!noAckMode) {
                int ack = readByte();
                if (ack == '-') continue;
                if (ack != '+' && ack != '$') continue;
                if (ack == '$') return readPacketBodyAfterDollar();
            }
            return readPacket();
        }
        throw new IOException("GDB-RSP ACK retry limit exceeded for: " + payload);
    }

    static byte[] encodePacket(String payload) {
        byte[] raw = payload.getBytes(StandardCharsets.ISO_8859_1);
        int sum = 0;
        for (byte b : raw) sum = (sum + (b & 0xff)) & 0xff;
        String framed = "$" + payload + "#%02x".formatted(sum);
        return framed.getBytes(StandardCharsets.ISO_8859_1);
    }

    static String decodeRle(String body) {
        if (body.indexOf('*') < 0) return body;
        var sb = new StringBuilder(body.length() + 16);
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (i + 2 < body.length() && body.charAt(i + 1) == '*') {
                int repeat = (body.charAt(i + 2) & 0xff) - 29;
                sb.append(c);
                for (int r = 0; r < repeat; r++) sb.append(c);
                i += 2;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private String readPacket() throws IOException {
        int b;
        do {
            b = readByte();
        } while (b != '$');
        return readPacketBodyAfterDollar();
    }

    private String readPacketBodyAfterDollar() throws IOException {
        var buf = new ByteArrayOutputStream(256);
        int sum = 0;
        while (true) {
            int b = readByte();
            if (b == '#') break;
            if (b == '}') {
                sum = (sum + b) & 0xff;
                int esc = readByte();
                sum = (sum + esc) & 0xff;
                buf.write(esc ^ 0x20);
            } else {
                sum = (sum + b) & 0xff;
                buf.write(b);
            }
        }
        int hi = Character.digit(readByte(), 16);
        int lo = Character.digit(readByte(), 16);
        int expected = (hi << 4) | lo;
        if (!noAckMode) {
            out.write(expected == sum ? '+' : '-');
            out.flush();
        }
        return decodeRle(buf.toString(StandardCharsets.ISO_8859_1));
    }

    private int readByte() throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException("GDB-RSP remote peer closed connection.");
        return b;
    }

    private static int parseSignal(String stopReply) {
        if (stopReply != null && stopReply.length() >= 3 && (stopReply.charAt(0) == 'S' || stopReply.charAt(0) == 'T')) {
            try { return Integer.parseInt(stopReply.substring(1, 3), 16); } catch (NumberFormatException ignored) {}
        }
        return 0;
    }

    private static long parseLittleEndianHex(String hex) {
        long val = 0;
        int bytes = hex.length() / 2;
        for (int i = 0; i < bytes; i++) {
            int b = Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            val |= ((long) b & 0xffL) << (i * 8);
        }
        return val;
    }

    @Override
    public synchronized void close() {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
            socket = null;
            in = null;
            out = null;
        }
    }
}
