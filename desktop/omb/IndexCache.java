package omb;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Persistent disk-cached binary analysis index (`~/.ohmybinary/cache/<sha256>.ombidx`).
 * Stores precomputed XREFs, strings/imports catalog, RTTI VTables, and FLIRT hits so reopening
 * large PE/ELF binaries skips redundant full-binary parallel decoding.
 */
final class IndexCache {
    private static final String MAGIC = "OMBIDX01";
    private static final int MAX_LIST = 500_000;

    record Snapshot(
        Map<Long, List<Analysis.Ref>> incoming,
        Map<Long, List<Analysis.Ref>> outgoing,
        Map<Long, List<Analysis.Ref>> dataIncoming,
        List<Catalog.Entry> strings,
        List<Catalog.Entry> imports,
        List<RttiScanner.VTableInfo> vtables,
        List<FlirtMatcher.Hit> flirtHits,
        int count,
        boolean partial
    ) {}

    private IndexCache() {}

    static Path cacheFile(Image image) {
        String root = System.getProperty("omb.projects",
            Path.of(System.getProperty("user.home"), ".ohmybinary", "projects").toString());
        if (root.isBlank() || !image.hash().matches("[a-f0-9]{64}")
                || image.ranges().isEmpty() || image.ranges().getFirst().origin() == Image.Origin.EXAMPLE) {
            return null;
        }
        return Path.of(root).getParent().resolve("cache").resolve(image.hash() + ".ombidx");
    }

    static void save(Path dest, Image image, Analysis data) throws IOException {
        if (dest == null) return;
        Path parent = dest.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        Path tmp = Files.createTempFile(parent, ".ombidx-", ".tmp");
        try {
            try (var out = new DataOutputStream(new BufferedOutputStream(new GZIPOutputStream(Files.newOutputStream(tmp))))) {
                out.writeUTF(MAGIC);
                out.writeUTF(image.hash());
                out.writeInt(image.ranges().size());
                out.writeInt(data.count);
                out.writeBoolean(data.partial);

                writeRefMap(out, data.incoming);
                writeRefMap(out, data.outgoing);
                writeRefMap(out, data.dataIncoming);
                writeCatalogList(out, data.catalog.strings);
                writeCatalogList(out, data.catalog.imports);

                out.writeInt(data.vtables.size());
                for (var vt : data.vtables) {
                    out.writeUTF(vt.className());
                    out.writeLong(vt.vtableRva());
                    out.writeLong(vt.colRva());
                    out.writeInt(vt.methods().size());
                    for (long m : vt.methods()) out.writeLong(m);
                }
                out.writeInt(data.flirtHits.size());
                for (var fh : data.flirtHits) {
                    out.writeLong(fh.rva());
                    out.writeUTF(fh.name());
                    out.writeUTF(fh.category());
                }
                out.flush();
            }
            try {
                Files.move(tmp, dest, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    static Snapshot load(Path src, Image image) {
        if (src == null || !Files.isRegularFile(src)) return null;
        try (var in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(Files.newInputStream(src))))) {
            if (!MAGIC.equals(in.readUTF())) return null;
            if (!image.hash().equals(in.readUTF())) return null;
            if (image.ranges().size() != in.readInt()) return null;
            int count = in.readInt();
            boolean partial = in.readBoolean();

            var inc = readRefMap(in);
            var out = readRefMap(in);
            var dinc = readRefMap(in);
            var strs = readCatalogList(in);
            var imps = readCatalogList(in);

            int vtN = bound(in.readInt());
            List<RttiScanner.VTableInfo> vtables = new ArrayList<>(vtN);
            for (int i = 0; i < vtN; i++) {
                String cls = in.readUTF();
                long vtRva = in.readLong(), colRva = in.readLong();
                int mN = bound(in.readInt());
                List<Long> methods = new ArrayList<>(mN);
                for (int j = 0; j < mN; j++) methods.add(in.readLong());
                vtables.add(new RttiScanner.VTableInfo(cls, vtRva, colRva, List.copyOf(methods)));
            }
            int flN = bound(in.readInt());
            List<FlirtMatcher.Hit> flirts = new ArrayList<>(flN);
            for (int i = 0; i < flN; i++) {
                flirts.add(new FlirtMatcher.Hit(in.readLong(), in.readUTF(), in.readUTF()));
            }
            if (in.read() != -1) return null; // verify GZIP CRC32 trailer
            return new Snapshot(inc, out, dinc, strs, imps, List.copyOf(vtables), List.copyOf(flirts), count, partial);
        } catch (IOException | IllegalArgumentException ex) {
            return null;
        }
    }

    private static int bound(int n) throws IOException {
        if (n < 0 || n > MAX_LIST) throw new IOException("Index cache count out of bounds: " + n);
        return n;
    }

    private static void writeRefMap(DataOutputStream out, Map<Long, List<Analysis.Ref>> map) throws IOException {
        out.writeInt(map.size());
        for (var e : map.entrySet()) {
            out.writeLong(e.getKey());
            var list = e.getValue();
            out.writeInt(list.size());
            for (var r : list) {
                out.writeLong(r.from());
                out.writeLong(r.to());
                out.writeUTF(r.kind());
            }
        }
    }

    private static Map<Long, List<Analysis.Ref>> readRefMap(DataInputStream in) throws IOException {
        int n = bound(in.readInt());
        Map<Long, List<Analysis.Ref>> map = new HashMap<>(Math.max(16, n));
        for (int i = 0; i < n; i++) {
            long k = in.readLong();
            int sz = bound(in.readInt());
            List<Analysis.Ref> list = new ArrayList<>(sz);
            for (int j = 0; j < sz; j++) list.add(new Analysis.Ref(in.readLong(), in.readLong(), in.readUTF()));
            map.put(k, list);
        }
        return map;
    }

    private static void writeCatalogList(DataOutputStream out, List<Catalog.Entry> list) throws IOException {
        out.writeInt(list.size());
        for (var e : list) {
            out.writeLong(e.address());
            out.writeUTF(e.kind());
            out.writeUTF(e.value());
            out.writeInt(e.uses().size());
            for (long u : e.uses()) out.writeLong(u);
        }
    }

    private static List<Catalog.Entry> readCatalogList(DataInputStream in) throws IOException {
        int n = bound(in.readInt());
        List<Catalog.Entry> list = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            long addr = in.readLong();
            String kind = in.readUTF(), val = in.readUTF();
            int uN = bound(in.readInt());
            List<Long> uses = new ArrayList<>(uN);
            for (int j = 0; j < uN; j++) uses.add(in.readLong());
            list.add(new Catalog.Entry(addr, kind, val, List.copyOf(uses)));
        }
        return list;
    }
}
