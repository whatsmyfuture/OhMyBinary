package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.dec.CodeReader;
import com.github.icedland.iced.x86.dec.Decoder;
import com.github.icedland.iced.x86.fmt.StringOutput;
import com.github.icedland.iced.x86.fmt.intel.IntelFormatter;
import java.io.EOFException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.PriorityQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.stream.IntStream;

/**
 * Pure-Java disk-backed exhaustive XREF database ({@code ~/.ohmybinary/cache/<sha256>.ombx}).
 *
 * <p>Eliminates OhMyBinary's in-memory 32 MB / 400K XREF ceiling so multi-hundred-megabyte
 * binaries (such as 300+ MB {@code chrome.dll} or {@code msedge.dll} with 600K-1.56M functions)
 * can be indexed exhaustively via streaming external K-way merge-sort and queried in sub-millisecond
 * time with minimal heap usage.
 *
 * <p>Windows file-handle safety: all random-access queries use thread-safe positional
 * {@link FileChannel#read(ByteBuffer, long)} under a read-write lock (never {@code MappedByteBuffer}),
 * guaranteeing immediate lock release on {@link #close()}.
 */
final class DiskXrefStore implements AutoCloseable {
    private static final byte[] MAGIC = "OMBXRF01".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_SIZE = 128;
    private static final int COMPACT_RECORD_SIZE = 16;
    private static final int WIDE_RECORD_SIZE = 28;
    private static final int TOP_TARGET_RECORD_SIZE = 16;
    private static final int MAX_TOP_TARGETS = 100;

    private static final int FLAG_WIDE64 = 1;
    private static final int FLAG_COMPLETE = 2;

    static final int DEFAULT_QUERY_LIMIT = 4096;
    private static final int FLUSH_THRESHOLD = 1_000_000;
    private static final int MAX_MERGE_FANIN = 64;
    private static final int IO_BUFFER_BYTES = 256 * 1024;
    private static final int LEAF_RECORDS = 256;
    private static final int STREAM_CHUNK_RECORDS = 512;
    private static final int FENCE_BUCKETS = 128;
    private static final int CATALOG_LIMIT = 250_000;
    private static final int MAX_DATA_SECTION_SCAN = 64 * 1024 * 1024;

    private static final byte KIND_CALL = 0;
    private static final byte KIND_JUMP = 1;
    private static final byte KIND_ADDR = 2;
    private static final byte KIND_DATA = 3;
    private static final byte KIND_MEM = 4;
    private static final byte KIND_PTR = 5;
    private static final String[] KIND_NAMES = {"call", "jump", "addr", "data", "mem", "ptr"};
    private static final long[] EMPTY_LONGS = new long[0];

    record BuildStats(long totalXrefs, long incomingCount, long outgoingCount, long dataIncomingCount,
                      long fileBytes, int functionsScanned, long elapsedMs, boolean complete) {}

    record TopTarget(long rva, int uniqueCallers, int totalCalls) {}

    private record TableMeta(long offset, long count, long[] fenceKeys, long[] fenceIndices) {}

    private final Path path;
    private final boolean wide64;
    private final int recordSize;
    private final boolean complete;
    private final int functionsScanned;
    private final long totalXrefs;
    private final long fileBytes;
    private final TableMeta incomingTable;
    private final TableMeta outgoingTable;
    private final TableMeta dataIncomingTable;
    private final List<TopTarget> topTargets;
    private final BuildStats buildStats;

    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();
    private FileChannel channel;
    private volatile boolean open;

    private DiskXrefStore(Path path, FileChannel channel, boolean wide64, boolean complete,
                          int functionsScanned, long totalXrefs, long fileBytes,
                          TableMeta incomingTable, TableMeta outgoingTable, TableMeta dataIncomingTable,
                          List<TopTarget> topTargets, long elapsedMs) {
        this.path = path;
        this.channel = channel;
        this.wide64 = wide64;
        this.recordSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;
        this.complete = complete;
        this.functionsScanned = functionsScanned;
        this.totalXrefs = totalXrefs;
        this.fileBytes = fileBytes;
        this.incomingTable = incomingTable;
        this.outgoingTable = outgoingTable;
        this.dataIncomingTable = dataIncomingTable;
        this.topTargets = topTargets;
        this.buildStats = new BuildStats(totalXrefs, incomingTable.count(), outgoingTable.count(),
            dataIncomingTable.count(), fileBytes, functionsScanned, elapsedMs, complete);
        this.open = true;
    }

    /** Returns the persistent {@code .ombx} cache path for {@code image}, or {@code null} if not cacheable. */
    static Path storeFile(Image image) {
        if (image == null) return null;
        String root = System.getProperty("omb.projects",
            Path.of(System.getProperty("user.home"), ".ohmybinary", "projects").toString());
        if (root.isBlank() || image.hash() == null || !image.hash().matches("[a-f0-9]{64}")
                || image.ranges().isEmpty() || image.ranges().getFirst().origin() == Image.Origin.EXAMPLE) {
            return null;
        }
        Path parent = Path.of(root).toAbsolutePath().getParent();
        return (parent != null ? parent : Path.of(root)).resolve("cache").resolve(image.hash() + ".ombx");
    }

    /** Opens an existing {@code .ombx} store if its header, SHA-256, range count, and bounds match {@code image}. */
    static DiskXrefStore openIfValid(Path path, Image image) {
        return openInternal(path, image, 0L);
    }

    private static DiskXrefStore openInternal(Path path, Image image, long elapsedMs) {
        if (path == null || image == null || !Files.isRegularFile(path)) return null;
        byte[] expectedSha = parseSha256(image.hash());
        if (expectedSha == null) return null;
        FileChannel ch = null;
        boolean handedOff = false;
        try {
            ch = FileChannel.open(path, StandardOpenOption.READ);
            long size = ch.size();
            if (size < HEADER_SIZE) return null;

            ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
            readFully(ch, hdr, 0L);
            hdr.flip();

            for (byte b : MAGIC) {
                if (hdr.get() != b) return null;
            }
            for (int i = 0; i < 32; i++) {
                if (hdr.get() != expectedSha[i]) return null;
            }

            int flags = hdr.getInt();
            boolean wide64 = (flags & FLAG_WIDE64) != 0;
            boolean complete = (flags & FLAG_COMPLETE) != 0;
            if (!complete) return null;

            int rangeCount = hdr.getInt();
            if (rangeCount != image.ranges().size()) return null;

            int functionsScanned = hdr.getInt();
            int topTargetsCount = hdr.getInt();
            if (functionsScanned < 0 || topTargetsCount < 0 || topTargetsCount > MAX_TOP_TARGETS) return null;

            long totalXrefs = hdr.getLong();
            long incomingCount = hdr.getLong();
            long incomingOffset = hdr.getLong();
            long outgoingCount = hdr.getLong();
            long outgoingOffset = hdr.getLong();
            long dataIncomingCount = hdr.getLong();
            long dataIncomingOffset = hdr.getLong();
            long topTargetsOffset = hdr.getLong();
            long fileSizeCheck = hdr.getLong();

            if (fileSizeCheck != size || totalXrefs < 0
                    || incomingCount < 0 || outgoingCount < 0 || dataIncomingCount < 0) {
                return null;
            }

            long recSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;
            long inBytes = Math.multiplyExact(incomingCount, recSize);
            long outBytes = Math.multiplyExact(outgoingCount, recSize);
            long dataBytes = Math.multiplyExact(dataIncomingCount, recSize);
            long topBytes = Math.multiplyExact((long) topTargetsCount, (long) TOP_TARGET_RECORD_SIZE);

            if (outgoingOffset != HEADER_SIZE) return null;
            if (incomingOffset != Math.addExact(outgoingOffset, outBytes)) return null;
            if (dataIncomingOffset != Math.addExact(incomingOffset, inBytes)) return null;
            if (topTargetsOffset != Math.addExact(dataIncomingOffset, dataBytes)) return null;
            if (Math.addExact(topTargetsOffset, topBytes) != size) return null;

            List<TopTarget> topList;
            if (topTargetsCount == 0) {
                topList = List.of();
            } else {
                ByteBuffer topBuf = ByteBuffer.allocate((int) topBytes).order(ByteOrder.LITTLE_ENDIAN);
                readFully(ch, topBuf, topTargetsOffset);
                topBuf.flip();
                List<TopTarget> tmp = new ArrayList<>(topTargetsCount);
                for (int i = 0; i < topTargetsCount; i++) {
                    long rva = topBuf.getLong();
                    int uniq = topBuf.getInt();
                    int calls = topBuf.getInt();
                    tmp.add(new TopTarget(rva, uniq, calls));
                }
                topList = List.copyOf(tmp);
            }

            ByteBuffer keyBuf = ByteBuffer.allocate(wide64 ? 8 : 4).order(ByteOrder.LITTLE_ENDIAN);
            TableMeta inMeta = buildTableMeta(ch, incomingOffset, incomingCount, wide64, keyBuf);
            TableMeta outMeta = buildTableMeta(ch, outgoingOffset, outgoingCount, wide64, keyBuf);
            TableMeta dataMeta = buildTableMeta(ch, dataIncomingOffset, dataIncomingCount, wide64, keyBuf);

            DiskXrefStore store = new DiskXrefStore(path, ch, wide64, complete, functionsScanned,
                totalXrefs, size, inMeta, outMeta, dataMeta, topList, elapsedMs);
            handedOff = true;
            return store;
        } catch (IOException | ArithmeticException ex) {
            return null;
        } finally {
            if (!handedOff && ch != null) {
                try { ch.close(); } catch (IOException ignored) {}
            }
        }
    }

    /**
     * Exhaustively scans all non-GAP functions and readable non-executable data sections in {@code image},
     * builds a sorted on-disk {@code .ombx} database via streaming external merge-sort, publishes it
     * atomically to {@code dest}, and returns an open {@code DiskXrefStore} handle.
     *
     * <p>Returns {@code null} without modifying {@code dest} if {@code cancelled} triggers before completion.
     */
    static DiskXrefStore build(Path dest, Image image, Symbols symbols, Catalog catalogOrNull,
                               BooleanSupplier cancelled, BiConsumer<Integer, Long> progress) throws IOException {
        Objects.requireNonNull(dest, "dest");
        Objects.requireNonNull(image, "image");
        byte[] sha = parseSha256(image.hash());
        if (sha == null) {
            throw new IllegalArgumentException("Image SHA-256 hash must be 64 lowercase hex characters");
        }

        long t0 = System.nanoTime();
        Path absDest = dest.toAbsolutePath();
        Path parent = absDest.getParent();
        if (parent != null) Files.createDirectories(parent);

        boolean wide64 = needsWide64(image);
        RangeIndex rangeIdx = new RangeIndex(image.ranges());
        SectionIndex secIdx = new SectionIndex(image.sections());

        List<Image.Range> toScan = new ArrayList<>(image.ranges().size());
        byte[] data = image.data();
        for (var r : image.ranges()) {
            if (r.origin() == Image.Origin.GAP) continue;
            if (r.size() <= 0 || r.offset() < 0 || r.offset() + r.size() > data.length) continue;
            toScan.add(r);
        }

        boolean outgoingPresorted = isStrictlyAscending(toScan);
        RunSpiller inSpiller = new RunSpiller(parent, wide64, "in");
        RunSpiller outSpiller = outgoingPresorted ? null : new RunSpiller(parent, wide64, "out");
        RunSpiller dataSpiller = new RunSpiller(parent, wide64, "data");
        Path tmpOut = Files.createTempFile(parent, ".ombx-", ".tmp");

        try {
            int procs = Math.max(1, Runtime.getRuntime().availableProcessors());
            int batchSize = toScan.size() >= 4096 ? 4096 : 512;
            AtomicInteger catalogCounter = new AtomicInteger(0);
            long totalXrefs = 0L;
            long outgoingCount = 0L;
            int functionsDone = 0;
            long finalSize;

            try (FileChannel outCh = FileChannel.open(tmpOut,
                    StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer zeroHdr = ByteBuffer.allocate(HEADER_SIZE);
                writeFully(outCh, zeroHdr);

                long outgoingOffset = HEADER_SIZE;
                ByteBuffer directOutBuf = outgoingPresorted
                    ? ByteBuffer.allocate(IO_BUFFER_BYTES).order(ByteOrder.LITTLE_ENDIAN) : null;
                int recSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;

                for (int b0 = 0; b0 < toScan.size(); b0 += batchSize) {
                    if (isCancelled(cancelled)) return null;
                    int b1 = Math.min(toScan.size(), b0 + batchSize);
                    int count = b1 - b0;
                    int slices = Math.min(procs, Math.max(1, count / 32));
                    int sliceSize = (count + slices - 1) / slices;
                    boolean wantCatalog = catalogOrNull != null && catalogCounter.get() < CATALOG_LIMIT;

                    final int batchStart = b0;
                    final int batchEnd = b1;
                    List<SliceOutput> outputs = IntStream.range(0, slices).parallel().mapToObj(s -> {
                        int s0 = batchStart + s * sliceSize;
                        int s1 = Math.min(batchEnd, s0 + sliceSize);
                        if (s0 >= s1 || isCancelled(cancelled)) {
                            return SliceOutput.empty(wide64);
                        }
                        if (image.isa() == Image.Isa.ARM64) {
                            return scanArm64Slice(image, data, toScan, s0, s1, rangeIdx, secIdx,
                                wide64, wantCatalog, catalogCounter, cancelled);
                        }
                        return scanX86Slice(image, data, toScan, s0, s1, rangeIdx, secIdx,
                            wide64, wantCatalog, catalogCounter, cancelled);
                    }).toList();

                    if (isCancelled(cancelled)) return null;

                    for (SliceOutput so : outputs) {
                        if (catalogOrNull != null && !so.catalogHits.isEmpty()) {
                            for (CatalogHit hit : so.catalogHits) {
                                catalogOrNull.observe(hit.target, hit.rva, hit.asm);
                            }
                        }
                        inSpiller.appendAll(so.incoming);
                        if (outgoingPresorted) {
                            outgoingCount += streamVec(outCh, directOutBuf, so.outgoing, wide64, recSize);
                        } else {
                            outSpiller.appendAll(so.outgoing);
                        }
                        dataSpiller.appendAll(so.dataIncoming);
                        totalXrefs += so.xrefCount;
                    }
                    functionsDone = b1;
                    if (progress != null) progress.accept(functionsDone, totalXrefs);
                }

                if (isCancelled(cancelled)) return null;

                if (outgoingPresorted) {
                    if (directOutBuf.position() > 0) {
                        directOutBuf.flip();
                        writeFully(outCh, directOutBuf);
                        directOutBuf.clear();
                    }
                } else {
                    outgoingCount = outSpiller.mergeInto(outCh, null, cancelled);
                    if (isCancelled(cancelled)) return null;
                }

                // Scan readable non-executable data sections (up to 64 MB per section) for function pointers ("ptr")
                long ptrXrefs = scanDataPointers(image, data, rangeIdx, symbols, inSpiller, cancelled);
                if (isCancelled(cancelled)) return null;
                totalXrefs += ptrXrefs;
                if (progress != null) progress.accept(functionsDone, totalXrefs);

                // External merge-sort incoming and dataIncoming directly into the .ombx file
                long incomingOffset = outCh.position();
                TopTargetTracker topTracker = new TopTargetTracker(rangeIdx);
                long incomingCount = inSpiller.mergeInto(outCh, topTracker, cancelled);
                if (isCancelled(cancelled)) return null;

                long dataIncomingOffset = outCh.position();
                long dataIncomingCount = dataSpiller.mergeInto(outCh, null, cancelled);
                if (isCancelled(cancelled)) return null;

                long topTargetsOffset = outCh.position();
                List<TopTarget> topList = topTracker.finish();
                if (!topList.isEmpty()) {
                    ByteBuffer topBuf = ByteBuffer.allocate(topList.size() * TOP_TARGET_RECORD_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
                    for (TopTarget tt : topList) {
                        topBuf.putLong(tt.rva());
                        topBuf.putInt(tt.uniqueCallers());
                        topBuf.putInt(tt.totalCalls());
                    }
                    topBuf.flip();
                    writeFully(outCh, topBuf);
                }

                finalSize = outCh.position();
                ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
                hdr.put(MAGIC);
                hdr.put(sha);
                hdr.putInt((wide64 ? FLAG_WIDE64 : 0) | FLAG_COMPLETE);
                hdr.putInt(image.ranges().size());
                hdr.putInt(functionsDone);
                hdr.putInt(topList.size());
                hdr.putLong(totalXrefs);
                hdr.putLong(incomingCount);
                hdr.putLong(incomingOffset);
                hdr.putLong(outgoingCount);
                hdr.putLong(outgoingOffset);
                hdr.putLong(dataIncomingCount);
                hdr.putLong(dataIncomingOffset);
                hdr.putLong(topTargetsOffset);
                hdr.putLong(finalSize);
                hdr.flip();
                outCh.position(0L);
                writeFully(outCh, hdr);
                outCh.force(false);
            }

            if (isCancelled(cancelled)) return null;

            // Channel is closed before move (required on Windows); publish atomically with fallback
            moveReplace(tmpOut, absDest);
            tmpOut = null;

            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            DiskXrefStore opened = openInternal(absDest, image, elapsedMs);
            if (opened == null) {
                throw new IOException("Failed to verify newly built DiskXrefStore at " + absDest);
            }
            return opened;
        } finally {
            inSpiller.cleanup();
            if (outSpiller != null) outSpiller.cleanup();
            dataSpiller.cleanup();
            if (tmpOut != null) {
                try { Files.deleteIfExists(tmpOut); } catch (IOException ignored) {}
            }
        }
    }

    // ---- Query API ----

    List<Analysis.Ref> incoming(long funcStartRva) {
        return incoming(funcStartRva, DEFAULT_QUERY_LIMIT);
    }

    List<Analysis.Ref> incoming(long funcStartRva, int limit) {
        return query(incomingTable, funcStartRva, limit);
    }

    List<Analysis.Ref> outgoing(long funcStartRva) {
        return outgoing(funcStartRva, DEFAULT_QUERY_LIMIT);
    }

    List<Analysis.Ref> outgoing(long funcStartRva, int limit) {
        return query(outgoingTable, funcStartRva, limit);
    }

    List<Analysis.Ref> dataIncoming(long dataRva) {
        return dataIncoming(dataRva, DEFAULT_QUERY_LIMIT);
    }

    List<Analysis.Ref> dataIncoming(long dataRva, int limit) {
        return query(dataIncomingTable, dataRva, limit);
    }

    int incomingCount(long funcStartRva) {
        return countForKey(incomingTable, funcStartRva);
    }

    int outgoingCount(long funcStartRva) {
        return countForKey(outgoingTable, funcStartRva);
    }

    int dataIncomingCount(long dataRva) {
        return countForKey(dataIncomingTable, dataRva);
    }

    List<TopTarget> topCalledTargets() { return topTargets; }
    long totalXrefs() { return totalXrefs; }
    long incomingTotal() { return incomingTable.count(); }
    long outgoingTotal() { return outgoingTable.count(); }
    long dataIncomingTotal() { return dataIncomingTable.count(); }
    long fileBytes() { return fileBytes; }
    Path filePath() { return path; }
    boolean isOpen() { return open; }
    boolean isWide64() { return wide64; }
    boolean isComplete() { return complete; }
    int functionsScanned() { return functionsScanned; }
    BuildStats buildStats() { return buildStats; }

    @Override
    public void close() {
        rwLock.writeLock().lock();
        try {
            open = false;
            if (channel != null) {
                try { channel.close(); } catch (IOException ignored) {}
                channel = null;
            }
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private List<Analysis.Ref> query(TableMeta table, long targetKey, int limit) {
        if (limit <= 0 || table.count() == 0 || !open) return List.of();
        if (!wide64 && Long.compareUnsigned(targetKey, 0xFFFF_FFFFL) > 0) return List.of();
        rwLock.readLock().lock();
        try {
            FileChannel ch = this.channel;
            if (ch == null) return List.of();

            long count = table.count();
            long lo;
            long hi;
            long[] fKeys = table.fenceKeys();
            if (fKeys.length > 0) {
                int b = fenceLowerBound(fKeys, targetKey);
                if (b == 0) {
                    lo = 0L;
                    hi = 0L;
                } else {
                    lo = table.fenceIndices()[b - 1] + 1L;
                    hi = table.fenceIndices()[b];
                }
            } else {
                lo = 0L;
                hi = count;
            }

            ByteBuffer keyBuf = ByteBuffer.allocate(wide64 ? 8 : 4).order(ByteOrder.LITTLE_ENDIAN);
            while (hi - lo > LEAF_RECORDS) {
                long mid = (lo + hi) >>> 1;
                long midKey = readKey(ch, table.offset(), mid, wide64, keyBuf);
                if (Long.compareUnsigned(midKey, targetKey) < 0) {
                    lo = mid + 1L;
                } else {
                    hi = mid;
                }
            }

            if (lo >= count) return List.of();

            int leafCount = (int) Math.min(LEAF_RECORDS, count - lo);
            ByteBuffer leafBuf = ByteBuffer.allocate(leafCount * recordSize).order(ByteOrder.LITTLE_ENDIAN);
            readFully(ch, leafBuf, table.offset() + lo * recordSize);

            // Finish lowerBound binary search inside the in-memory leaf page
            int subLo = 0;
            int subHi = (int) Math.min(hi - lo, leafCount);
            while (subLo < subHi) {
                int m = (subLo + subHi) >>> 1;
                long mk = keyAtBuffer(leafBuf, m * recordSize, wide64);
                if (Long.compareUnsigned(mk, targetKey) < 0) {
                    subLo = m + 1;
                } else {
                    subHi = m;
                }
            }

            List<Analysis.Ref> result = new ArrayList<>();
            int idx = subLo;
            while (idx < leafCount && result.size() < limit) {
                int off = idx * recordSize;
                long k = keyAtBuffer(leafBuf, off, wide64);
                if (k != targetKey) return result.isEmpty() ? List.of() : List.copyOf(result);
                result.add(refAtBuffer(leafBuf, off, wide64));
                idx++;
            }

            long diskPos = lo + idx;
            if (result.size() < limit && diskPos < count) {
                ByteBuffer chunkBuf = ByteBuffer.allocate(STREAM_CHUNK_RECORDS * recordSize)
                    .order(ByteOrder.LITTLE_ENDIAN);
                while (result.size() < limit && diskPos < count) {
                    int n = (int) Math.min(STREAM_CHUNK_RECORDS, count - diskPos);
                    chunkBuf.clear();
                    chunkBuf.limit(n * recordSize);
                    readFully(ch, chunkBuf, table.offset() + diskPos * recordSize);
                    for (int i = 0; i < n && result.size() < limit; i++) {
                        int off = i * recordSize;
                        long k = keyAtBuffer(chunkBuf, off, wide64);
                        if (k != targetKey) return List.copyOf(result);
                        result.add(refAtBuffer(chunkBuf, off, wide64));
                    }
                    diskPos += n;
                }
            }
            return result.isEmpty() ? List.of() : List.copyOf(result);
        } catch (ClosedChannelException ex) {
            return List.of();
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed querying DiskXrefStore " + path, ex);
        } finally {
            rwLock.readLock().unlock();
        }
    }

    private int countForKey(TableMeta table, long targetKey) {
        if (table.count() == 0 || !open) return 0;
        if (!wide64 && Long.compareUnsigned(targetKey, 0xFFFF_FFFFL) > 0) return 0;
        rwLock.readLock().lock();
        try {
            FileChannel ch = this.channel;
            if (ch == null) return 0;
            ByteBuffer keyBuf = ByteBuffer.allocate(wide64 ? 8 : 4).order(ByteOrder.LITTLE_ENDIAN);
            long lb = findBound(ch, table, targetKey, false, keyBuf);
            if (lb >= table.count()) return 0;
            if (readKey(ch, table.offset(), lb, wide64, keyBuf) != targetKey) return 0;
            long ub = findBound(ch, table, targetKey, true, keyBuf);
            long diff = ub - lb;
            return diff > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) Math.max(0L, diff);
        } catch (ClosedChannelException ex) {
            return 0;
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed counting DiskXrefStore " + path, ex);
        } finally {
            rwLock.readLock().unlock();
        }
    }

    private long findBound(FileChannel ch, TableMeta table, long targetKey, boolean upper,
                           ByteBuffer keyBuf) throws IOException {
        long count = table.count();
        long lo;
        long hi;
        long[] fKeys = table.fenceKeys();
        if (fKeys.length > 0) {
            int b = upper ? fenceUpperBound(fKeys, targetKey) : fenceLowerBound(fKeys, targetKey);
            if (b == 0) return 0L;
            lo = table.fenceIndices()[b - 1] + 1L;
            hi = table.fenceIndices()[b];
        } else {
            lo = 0L;
            hi = count;
        }

        while (hi - lo > LEAF_RECORDS) {
            long mid = (lo + hi) >>> 1;
            long midKey = readKey(ch, table.offset(), mid, wide64, keyBuf);
            int cmp = Long.compareUnsigned(midKey, targetKey);
            if (upper ? cmp <= 0 : cmp < 0) {
                lo = mid + 1L;
            } else {
                hi = mid;
            }
        }

        if (lo >= hi || lo >= count) return lo;
        int n = (int) Math.min(hi - lo, count - lo);
        ByteBuffer leafBuf = ByteBuffer.allocate(n * recordSize).order(ByteOrder.LITTLE_ENDIAN);
        readFully(ch, leafBuf, table.offset() + lo * recordSize);

        int subLo = 0;
        int subHi = n;
        while (subLo < subHi) {
            int m = (subLo + subHi) >>> 1;
            long mk = keyAtBuffer(leafBuf, m * recordSize, wide64);
            int cmp = Long.compareUnsigned(mk, targetKey);
            if (upper ? cmp <= 0 : cmp < 0) {
                subLo = m + 1;
            } else {
                subHi = m;
            }
        }
        return lo + subLo;
    }

    private static int fenceLowerBound(long[] keys, long target) {
        int lo = 0, hi = keys.length;
        while (lo < hi) {
            int m = (lo + hi) >>> 1;
            if (Long.compareUnsigned(keys[m], target) < 0) lo = m + 1;
            else hi = m;
        }
        return lo;
    }

    private static int fenceUpperBound(long[] keys, long target) {
        int lo = 0, hi = keys.length;
        while (lo < hi) {
            int m = (lo + hi) >>> 1;
            if (Long.compareUnsigned(keys[m], target) <= 0) lo = m + 1;
            else hi = m;
        }
        return lo;
    }

    private static TableMeta buildTableMeta(FileChannel ch, long offset, long count, boolean wide64,
                                            ByteBuffer keyBuf) throws IOException {
        if (count < 4096) {
            return new TableMeta(offset, count, EMPTY_LONGS, EMPTY_LONGS);
        }
        long step = (count + FENCE_BUCKETS - 1) / FENCE_BUCKETS;
        int n = (int) ((count + step - 1) / step);
        long[] indices = new long[n + 1];
        long[] keys = new long[n];
        for (int i = 0; i < n; i++) {
            long idx = i * step;
            indices[i] = idx;
            keys[i] = readKey(ch, offset, idx, wide64, keyBuf);
        }
        indices[n] = count;
        return new TableMeta(offset, count, keys, indices);
    }

    private static long readKey(FileChannel ch, long tableOffset, long recordIndex, boolean wide64,
                                ByteBuffer keyBuf) throws IOException {
        long recSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;
        keyBuf.clear();
        readFully(ch, keyBuf, tableOffset + recordIndex * recSize);
        return wide64 ? keyBuf.getLong(0) : Integer.toUnsignedLong(keyBuf.getInt(0));
    }

    private static long keyAtBuffer(ByteBuffer buf, int off, boolean wide64) {
        return wide64 ? buf.getLong(off) : Integer.toUnsignedLong(buf.getInt(off));
    }

    private static Analysis.Ref refAtBuffer(ByteBuffer buf, int off, boolean wide64) {
        long from;
        long to;
        int kindCode;
        if (wide64) {
            from = buf.getLong(off + 8);
            to = buf.getLong(off + 16);
            kindCode = buf.getInt(off + 24);
        } else {
            from = Integer.toUnsignedLong(buf.getInt(off + 4));
            to = Integer.toUnsignedLong(buf.getInt(off + 8));
            kindCode = buf.getInt(off + 12);
        }
        String kind = (kindCode >= 0 && kindCode < KIND_NAMES.length) ? KIND_NAMES[kindCode] : "mem";
        return new Analysis.Ref(from, to, kind);
    }

    // ---- Zero-String Fast Parallel Scanners ----

    private record CatalogHit(long target, long rva, String asm) {}

    private static final class SliceOutput {
        final RecordVec incoming;
        final RecordVec outgoing;
        final RecordVec dataIncoming;
        final List<CatalogHit> catalogHits;
        long xrefCount;

        SliceOutput(boolean wide64, int initCap, boolean collectCatalog) {
            this.incoming = new RecordVec(wide64, initCap);
            this.outgoing = new RecordVec(wide64, initCap);
            this.dataIncoming = new RecordVec(wide64, Math.max(16, initCap / 4));
            this.catalogHits = collectCatalog ? new ArrayList<>(256) : List.of();
        }

        static SliceOutput empty(boolean wide64) {
            return new SliceOutput(wide64, 0, false);
        }
    }

    private static SliceOutput scanX86Slice(Image image, byte[] data, List<Image.Range> toScan,
                                            int s0, int s1, RangeIndex rangeIdx, SectionIndex secIdx,
                                            boolean wide64, boolean wantCatalog, AtomicInteger catalogCounter,
                                            BooleanSupplier cancelled) {
        int est = Math.max(64, (s1 - s0) * 8);
        SliceOutput out = new SliceOutput(wide64, est, wantCatalog);
        SliceCodeReader reader = new SliceCodeReader(data);
        int bits = image.bits();
        long base = image.base();
        Decoder decoder = new Decoder(bits, reader, 0L);
        Instruction ins = new Instruction();
        IntelFormatter fmt = wantCatalog ? newFormatter() : null;
        StringOutput text = wantCatalog ? new StringOutput() : null;

        for (int i = s0; i < s1; i++) {
            if ((i & 63) == 0 && isCancelled(cancelled)) break;
            Image.Range r = toScan.get(i);
            long funcStart = r.start();
            int size = r.size();
            reader.reset(r.offset(), size);
            decoder.setIP(base + funcStart);

            int pos = 0;
            while (pos < size) {
                decoder.decode(ins);
                int len = ins.getLength();
                if (len < 1 || pos + len > size) break;
                if (!ins.isInvalid()) {
                    long insRva = funcStart + pos;
                    int fc = ins.getFlowControl();
                    boolean isCall = (fc == FlowControl.CALL || fc == FlowControl.INDIRECT_CALL);
                    boolean isBranch = (fc == FlowControl.CONDITIONAL_BRANCH
                        || fc == FlowControl.UNCONDITIONAL_BRANCH
                        || fc == FlowControl.INDIRECT_BRANCH);

                    int op0 = ins.getOp0Kind();
                    long target = (op0 == OpKind.NEAR_BRANCH64 || op0 == OpKind.NEAR_BRANCH32 || op0 == OpKind.NEAR_BRANCH16)
                        ? ins.getNearBranchTarget() - base : -1L;

                    long relative = -1L;
                    if (ins.isIPRelativeMemoryOperand()) {
                        relative = ins.ipRelativeMemoryAddress() - base;
                    } else if (bits == 32 && ins.getOpCount() > 0) {
                        int opCount = ins.getOpCount();
                        for (int k = 0; k < opCount; k++) {
                            int ok = ins.getOpKind(k);
                            if (ok == OpKind.MEMORY && ins.getMemoryBase() == 0 && ins.getMemoryIndex() == 0) {
                                long disp = ins.getMemoryDisplacement64();
                                if (disp >= base) {
                                    relative = disp - base;
                                    break;
                                }
                            } else if (ok == OpKind.IMMEDIATE32) {
                                long imm = Integer.toUnsignedLong(ins.getImmediate32());
                                if (imm >= base) {
                                    long cand = imm - base;
                                    if (secIdx.containsNonExec(cand)) {
                                        relative = cand;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if (wantCatalog && catalogCounter.get() < CATALOG_LIMIT) {
                        long catTarget = relative;
                        if (catTarget == -1L && isCall) {
                            catTarget = fastX86ImportSlot(data, base, bits, rangeIdx, target, relative, isCall, isBranch);
                        }
                        if (catTarget >= 0 && catalogCounter.getAndIncrement() < CATALOG_LIMIT) {
                            fmt.formatMnemonic(ins, text);
                            String op = text.toStringAndReset();
                            fmt.formatAllOperands(ins, text);
                            String args = text.toStringAndReset();
                            out.catalogHits.add(new CatalogHit(catTarget, insRva, args.isEmpty() ? op : op + " " + args));
                        }
                    }

                    if (target != -1L && (isCall || isBranch)) {
                        long dstStart = rangeIdx.startAt(target);
                        if (dstStart >= 0) {
                            byte kind = isCall ? KIND_CALL : KIND_JUMP;
                            out.outgoing.add(funcStart, insRva, target, kind);
                            out.incoming.add(dstStart, insRva, target, kind);
                            out.xrefCount++;
                        }
                    }

                    if (relative != -1L) {
                        boolean isLea = ins.getMnemonic() == Mnemonic.LEA;
                        long dstStart = rangeIdx.startAt(relative);
                        if (dstStart >= 0 && isLea) {
                            out.outgoing.add(funcStart, insRva, relative, KIND_ADDR);
                            out.incoming.add(dstStart, insRva, relative, KIND_ADDR);
                            out.xrefCount++;
                        } else if (!isCall && !isBranch && secIdx.contains(relative)) {
                            byte kind = isLea ? KIND_DATA : KIND_MEM;
                            out.outgoing.add(funcStart, insRva, relative, kind);
                            out.dataIncoming.add(relative, insRva, relative, kind);
                            out.xrefCount++;
                        }
                    }
                }
                pos += len;
            }
        }
        return out;
    }

    private static SliceOutput scanArm64Slice(Image image, byte[] data, List<Image.Range> toScan,
                                              int s0, int s1, RangeIndex rangeIdx, SectionIndex secIdx,
                                              boolean wide64, boolean wantCatalog, AtomicInteger catalogCounter,
                                              BooleanSupplier cancelled) {
        int est = Math.max(64, (s1 - s0) * 8);
        SliceOutput out = new SliceOutput(wide64, est, wantCatalog);
        long[] adrpPage = new long[32];

        for (int i = s0; i < s1; i++) {
            if ((i & 63) == 0 && isCancelled(cancelled)) break;
            Image.Range r = toScan.get(i);
            long funcStart = r.start();
            int baseOff = r.offset();
            int size = r.size();
            Arrays.fill(adrpPage, -1L);

            for (int pos = 0; pos + 4 <= size; pos += 4) {
                long insRva = funcStart + pos;
                int rawPos = baseOff + pos;
                int w = readLeInt(data, rawPos);

                boolean isCall = false;
                boolean isBranch = false;
                boolean isAdrOrAdrp = false;
                long target = -1L;
                long rel = -1L;
                String catOp = null;

                if (w == 0xD503201F) {
                    // NOP
                    continue;
                } else if ((w & 0xFFFFFC1F) == 0xD65F0000) {
                    // RET
                    Arrays.fill(adrpPage, -1L);
                    continue;
                } else if ((w & 0xFFFFFC1F) == 0xD61F0000) {
                    // BR
                    isBranch = true;
                    Arrays.fill(adrpPage, -1L);
                } else if ((w & 0xFFFFFC1F) == 0xD63F0000) {
                    // BLR
                    isCall = true;
                    for (int rr = 0; rr <= 18; rr++) adrpPage[rr] = -1L;
                } else if (((w >>> 26) & 0x3F) == 0x05 || ((w >>> 26) & 0x3F) == 0x25) {
                    // B / BL
                    boolean link = ((w >>> 26) & 0x3F) == 0x25;
                    long off = sext(w & 0x03FFFFFFL, 26) << 2;
                    target = insRva + off;
                    if (link) {
                        isCall = true;
                        catOp = "bl";
                        for (int rr = 0; rr <= 18; rr++) adrpPage[rr] = -1L;
                    } else {
                        isBranch = true;
                        Arrays.fill(adrpPage, -1L);
                    }
                } else if ((w & 0xFF000010) == 0x54000000) {
                    // B.cond
                    isBranch = true;
                    target = insRva + (sext((w >>> 5) & 0x7FFFFL, 19) << 2);
                } else if ((w & 0x7E000000) == 0x34000000) {
                    // CBZ / CBNZ
                    isBranch = true;
                    target = insRva + (sext((w >>> 5) & 0x7FFFFL, 19) << 2);
                } else if ((w & 0x7E000000) == 0x36000000) {
                    // TBZ / TBNZ
                    isBranch = true;
                    target = insRva + (sext((w >>> 5) & 0x3FFFL, 14) << 2);
                } else if ((w & 0x1F000000) == 0x10000000) {
                    // ADR / ADRP
                    boolean page = (w < 0);
                    int immlo = (w >>> 29) & 3;
                    int immhi = (w >>> 5) & 0x7FFFF;
                    long imm = sext(((long) immhi << 2) | immlo, 21);
                    rel = page ? ((insRva & ~0xFFFL) + (imm << 12)) : (insRva + imm);
                    isAdrOrAdrp = true;
                    catOp = page ? "adrp" : "adr";
                    int rd = w & 31;
                    if (page) {
                        if (rd < 31) adrpPage[rd] = rel;
                        boolean paired = false;
                        for (int look = 1; look <= 4 && pos + (look + 1) * 4 <= size; look++) {
                            int nw = readLeInt(data, rawPos + look * 4);
                            if ((nw & 0x7F000000) == 0x11000000 && ((nw >>> 29) & 3) == 0 && ((nw >>> 5) & 31) == rd) {
                                paired = true;
                                break;
                            }
                            if ((nw & 0x3B000000) == 0x39000000 && ((nw >>> 5) & 31) == rd) {
                                paired = true;
                                break;
                            }
                        }
                        if (paired) rel = -1L;
                    } else if (rd < 31) {
                        adrpPage[rd] = -1L;
                    }
                } else if ((w & 0x7F000000) == 0x11000000 && ((w >>> 29) & 3) == 0) {
                    // ADD imm (non-flag)
                    int rn = (w >>> 5) & 31;
                    int rd = w & 31;
                    if (rn < 31 && adrpPage[rn] >= 0) {
                        int shift = ((w >>> 22) & 3) == 1 ? 12 : 0;
                        long imm = ((w >>> 10) & 0xFFFL) << shift;
                        rel = adrpPage[rn] + imm;
                        catOp = "add";
                    }
                    if (rd < 31) adrpPage[rd] = -1L;
                } else if ((w & 0x3B000000) == 0x39000000) {
                    // LDR / STR unsigned imm
                    int sz = (w >>> 30) & 3;
                    boolean load = (((w >>> 22) & 3) & 1) != 0;
                    int rn = (w >>> 5) & 31;
                    int rt = w & 31;
                    if (rn < 31 && adrpPage[rn] >= 0) {
                        long imm = ((w >>> 10) & 0xFFFL) << sz;
                        rel = adrpPage[rn] + imm;
                        catOp = load ? "ldr" : "str";
                    }
                    if (load && rt < 31) adrpPage[rt] = -1L;
                } else {
                    // Other instruction writing rd (exclude stores STP/STR/STUR)
                    boolean isStore = ((w & 0x3A000000) == 0x28000000 && ((w >>> 22) & 1) == 0)
                        || ((w & 0x3B200C00) == 0x38000000 && (((w >>> 22) & 3) & 1) == 0)
                        || ((w & 0x3B200C00) == 0x38200800 && (((w >>> 22) & 3) & 1) == 0);
                    if (!isStore) {
                        int rd = w & 31;
                        if (rd < 31) adrpPage[rd] = -1L;
                    }
                    continue;
                }

                if (wantCatalog && catalogCounter.get() < CATALOG_LIMIT) {
                    long catTarget = rel;
                    if (catTarget == -1L && isCall && target != -1L) {
                        catTarget = fastArm64ThunkSlot(data, rangeIdx, target);
                    }
                    if (catTarget >= 0 && catalogCounter.getAndIncrement() < CATALOG_LIMIT) {
                        String asm = (catOp != null ? catOp : "ref") + " 0x" + Long.toHexString(catTarget);
                        out.catalogHits.add(new CatalogHit(catTarget, insRva, asm));
                    }
                }

                if (target != -1L && (isCall || isBranch)) {
                    long dstStart = rangeIdx.startAt(target);
                    if (dstStart >= 0) {
                        byte kind = isCall ? KIND_CALL : KIND_JUMP;
                        out.outgoing.add(funcStart, insRva, target, kind);
                        out.incoming.add(dstStart, insRva, target, kind);
                        out.xrefCount++;
                    }
                }

                if (rel != -1L) {
                    long dstStart = rangeIdx.startAt(rel);
                    if (dstStart >= 0 && isAdrOrAdrp) {
                        out.outgoing.add(funcStart, insRva, rel, KIND_ADDR);
                        out.incoming.add(dstStart, insRva, rel, KIND_ADDR);
                        out.xrefCount++;
                    } else if (!isCall && !isBranch && secIdx.contains(rel)) {
                        byte kind = isAdrOrAdrp ? KIND_DATA : KIND_MEM;
                        out.outgoing.add(funcStart, insRva, rel, kind);
                        out.dataIncoming.add(rel, insRva, rel, kind);
                        out.xrefCount++;
                    }
                }
            }
        }
        return out;
    }

    private static long scanDataPointers(Image image, byte[] data, RangeIndex rangeIdx, Symbols symbols,
                                         RunSpiller inSpiller, BooleanSupplier cancelled) throws IOException {
        if (image.ranges().isEmpty() || image.ranges().getFirst().origin() == Image.Origin.EXAMPLE) return 0L;
        if (rangeIdx.count == 0) return 0L;
        int stride = image.bits() == 64 ? 8 : 4;
        long base = image.base();
        long minRva = rangeIdx.minStart;
        long maxRva = rangeIdx.maxEnd;
        long emitted = 0L;

        for (var sec : image.sections()) {
            if (isCancelled(cancelled)) return emitted;
            if (sec.executable() || !sec.readable() || sec.rawSize() < stride || sec.rawOffset() < 0) continue;
            int limit = Math.min(sec.rawSize(), MAX_DATA_SECTION_SCAN);
            int maxAvail = data.length - sec.rawOffset();
            if (maxAvail < stride) continue;
            if (limit > maxAvail) limit = maxAvail;

            for (int off = 0; off + stride <= limit; off += stride) {
                if ((off & 0xFFFF) == 0 && isCancelled(cancelled)) return emitted;
                int filePos = sec.rawOffset() + off;
                long ptrVa = stride == 8 ? readLeLong(data, filePos) : Integer.toUnsignedLong(readLeInt(data, filePos));
                if (Long.compareUnsigned(ptrVa, base) <= 0) continue;
                long targetRva = ptrVa - base;
                if (targetRva < minRva || targetRva >= maxRva) continue;
                boolean isFunc = rangeIdx.isFunctionStart(targetRva);
                if (!isFunc && symbols != null) {
                    isFunc = symbols.isFunction(targetRva);
                }
                if (isFunc) {
                    long fromRva = sec.rva() + off;
                    inSpiller.add(targetRva, fromRva, targetRva, KIND_PTR);
                    emitted++;
                }
            }
        }
        return emitted;
    }

    private static long fastX86ImportSlot(byte[] data, long base, int bits, RangeIndex rangeIdx,
                                          long target, long relative, boolean isCall, boolean isBranch) {
        if (relative != -1L && (isCall || isBranch)) return relative;
        if (target == -1L) return -1L;
        int idx = rangeIdx.findIndex(target);
        if (idx < 0 || rangeIdx.ends[idx] - target < 6) return -1L;
        int pos = rangeIdx.offsets[idx] + (int) (target - rangeIdx.starts[idx]);
        if (pos < 0 || pos + 6 > data.length) return -1L;
        if (pos + 10 <= data.length
                && (data[pos] & 0xFF) == 0xF3 && (data[pos + 1] & 0xFF) == 0x0F
                && (data[pos + 2] & 0xFF) == 0x1E && (data[pos + 3] & 0xFF) == 0xFA
                && data[pos + 4] == (byte) 0xFF && data[pos + 5] == 0x25) {
            int disp = readLeInt(data, pos + 6);
            return bits == 64 ? target + 10 + disp : Integer.toUnsignedLong(disp) - base;
        }
        if (data[pos] != (byte) 0xFF || data[pos + 1] != 0x25) return -1L;
        int disp = readLeInt(data, pos + 2);
        return bits == 64 ? target + 6 + disp : Integer.toUnsignedLong(disp) - base;
    }

    private static long fastArm64ThunkSlot(byte[] data, RangeIndex rangeIdx, long target) {
        int idx = rangeIdx.findIndex(target);
        if (idx < 0 || rangeIdx.ends[idx] - target < 12) return -1L;
        int pos = rangeIdx.offsets[idx] + (int) (target - rangeIdx.starts[idx]);
        if (pos < 0 || pos + 12 > data.length) return -1L;
        int w0 = readLeInt(data, pos);
        int w1 = readLeInt(data, pos + 4);
        int w2 = readLeInt(data, pos + 8);
        if ((w0 & 0x9F000000) == 0x90000000 && (w1 & 0xFFC00000) == 0xF9400000 && (w2 & 0xFFFFFC1F) == 0xD61F0000) {
            int r0 = w0 & 31, r1t = w1 & 31, r1n = (w1 >>> 5) & 31, r2 = (w2 >>> 5) & 31;
            if (r0 == r1n && r1t == r2) {
                int immlo = (w0 >>> 29) & 3, immhi = (w0 >>> 5) & 0x7FFFF;
                long imm = sext(((long) immhi << 2) | immlo, 21);
                long page = (target & ~0xFFFL) + (imm << 12);
                long off = ((w1 >>> 10) & 0xFFFL) << 3;
                return page + off;
            }
        }
        return -1L;
    }

    // ---- Fast Primitive Indexes & Helpers ----

    private static final class SliceCodeReader extends CodeReader {
        private final byte[] data;
        private int pos;
        private int end;

        SliceCodeReader(byte[] data) {
            this.data = data;
        }

        void reset(int offset, int length) {
            this.pos = offset;
            this.end = offset + length;
        }

        @Override
        public int readByte() {
            return pos < end ? (data[pos++] & 0xFF) : -1;
        }
    }

    private static final class RangeIndex {
        final int count;
        final long[] starts;
        final long[] ends;
        final int[] offsets;
        final boolean[] isFunc;
        final long minStart;
        final long maxEnd;

        RangeIndex(List<Image.Range> ranges) {
            int n = ranges.size();
            this.count = n;
            this.starts = new long[n];
            this.ends = new long[n];
            this.offsets = new int[n];
            this.isFunc = new boolean[n];
            long min = Long.MAX_VALUE;
            long max = Long.MIN_VALUE;
            for (int i = 0; i < n; i++) {
                Image.Range r = ranges.get(i);
                long s = r.start();
                long e = r.end();
                starts[i] = s;
                ends[i] = e;
                offsets[i] = r.offset();
                isFunc[i] = r.isFunction();
                if (s < min) min = s;
                if (e > max) max = e;
            }
            this.minStart = n > 0 ? min : 0L;
            this.maxEnd = n > 0 ? max : 0L;
        }

        int findIndex(long rva) {
            if (count == 0 || rva < minStart || rva >= maxEnd) return -1;
            int low = 0, high = count;
            while (low < high) {
                int m = (low + high) >>> 1;
                long s = starts[m];
                if (rva < s) {
                    high = m;
                } else if (rva < ends[m]) {
                    return m;
                } else {
                    low = m + 1;
                }
            }
            return -1;
        }

        long startAt(long rva) {
            int idx = findIndex(rva);
            return idx >= 0 ? starts[idx] : -1L;
        }

        boolean isFunctionStart(long rva) {
            int idx = findIndex(rva);
            return idx >= 0 && starts[idx] == rva && isFunc[idx];
        }
    }

    private static final class SectionIndex {
        final long[] starts;
        final long[] ends;
        final boolean[] executable;

        SectionIndex(List<Image.SectionInfo> sections) {
            int n = sections.size();
            this.starts = new long[n];
            this.ends = new long[n];
            this.executable = new boolean[n];
            for (int i = 0; i < n; i++) {
                Image.SectionInfo s = sections.get(i);
                starts[i] = s.rva();
                ends[i] = s.virtualEnd();
                executable[i] = s.executable();
            }
        }

        boolean contains(long rva) {
            for (int i = 0; i < starts.length; i++) {
                if (rva >= starts[i] && rva < ends[i]) return true;
            }
            return false;
        }

        boolean containsNonExec(long rva) {
            for (int i = 0; i < starts.length; i++) {
                if (rva >= starts[i] && rva < ends[i]) return !executable[i];
            }
            return false;
        }
    }

    // ---- Top-100 Most-Called Target Tracker (O(1) RAM Streaming Aggregation) ----

    private static final class TopTargetTracker {
        private static final Comparator<TopTarget> MIN_HEAP_ORDER = Comparator
            .comparingInt(TopTarget::uniqueCallers)
            .thenComparingInt(TopTarget::totalCalls)
            .thenComparing((a, b) -> Long.compareUnsigned(b.rva(), a.rva()));

        private static final Comparator<TopTarget> RESULT_ORDER = Comparator
            .comparingInt(TopTarget::uniqueCallers).reversed()
            .thenComparing(Comparator.comparingInt(TopTarget::totalCalls).reversed())
            .thenComparing((a, b) -> Long.compareUnsigned(a.rva(), b.rva()));

        private final RangeIndex rangeIdx;
        private final PriorityQueue<TopTarget> minHeap = new PriorityQueue<>(MAX_TOP_TARGETS + 1, MIN_HEAP_ORDER);

        private boolean hasKey;
        private long curKey;
        private long curTotalCalls;
        private int curUniqueCallers;
        private long lastCallerStart = -1L;
        private int lastRangeIdx = -1;

        TopTargetTracker(RangeIndex rangeIdx) {
            this.rangeIdx = rangeIdx;
        }

        void accept(long key, long from, byte kind) {
            if (kind != KIND_CALL) return;
            if (!hasKey || key != curKey) {
                flushCurrent();
                hasKey = true;
                curKey = key;
                curTotalCalls = 0L;
                curUniqueCallers = 0;
                lastCallerStart = -1L;
            }
            curTotalCalls++;
            long callerStart = resolveCallerStart(from);
            if (callerStart != lastCallerStart) {
                curUniqueCallers++;
                lastCallerStart = callerStart;
            }
        }

        private long resolveCallerStart(long from) {
            int cached = lastRangeIdx;
            if (cached >= 0 && from >= rangeIdx.starts[cached] && from < rangeIdx.ends[cached]) {
                return rangeIdx.starts[cached];
            }
            int idx = rangeIdx.findIndex(from);
            if (idx >= 0) {
                lastRangeIdx = idx;
                return rangeIdx.starts[idx];
            }
            return from;
        }

        private void flushCurrent() {
            if (!hasKey || curTotalCalls <= 0L) return;
            int total = curTotalCalls > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) curTotalCalls;
            TopTarget cand = new TopTarget(curKey, curUniqueCallers, total);
            if (minHeap.size() < MAX_TOP_TARGETS) {
                minHeap.offer(cand);
            } else {
                TopTarget smallest = minHeap.peek();
                if (smallest != null && MIN_HEAP_ORDER.compare(cand, smallest) > 0) {
                    minHeap.poll();
                    minHeap.offer(cand);
                }
            }
        }

        List<TopTarget> finish() {
            flushCurrent();
            hasKey = false;
            if (minHeap.isEmpty()) return List.of();
            List<TopTarget> list = new ArrayList<>(minHeap);
            list.sort(RESULT_ORDER);
            return List.copyOf(list);
        }
    }

    // ---- Primitive Record Buffer & Streaming External K-Way Merge Sort ----

    private static final class RecordVec {
        final boolean wide64;
        int size;
        int[] ik, ifrom, ito;
        long[] lk, lfrom, lto;
        byte[] kinds;

        RecordVec(boolean wide64, int initCap) {
            this.wide64 = wide64;
            int cap = Math.max(0, initCap);
            if (cap > 0) allocate(cap);
        }

        private void allocate(int cap) {
            if (wide64) {
                lk = new long[cap];
                lfrom = new long[cap];
                lto = new long[cap];
            } else {
                ik = new int[cap];
                ifrom = new int[cap];
                ito = new int[cap];
            }
            kinds = new byte[cap];
        }

        private void ensureCapacity(int needed) {
            int curCap = kinds == null ? 0 : kinds.length;
            if (needed <= curCap) return;
            int nextCap = curCap == 0 ? Math.max(64, needed) : Math.max(needed, curCap + (curCap >>> 1));
            if (wide64) {
                lk = lk == null ? new long[nextCap] : Arrays.copyOf(lk, nextCap);
                lfrom = lfrom == null ? new long[nextCap] : Arrays.copyOf(lfrom, nextCap);
                lto = lto == null ? new long[nextCap] : Arrays.copyOf(lto, nextCap);
            } else {
                ik = ik == null ? new int[nextCap] : Arrays.copyOf(ik, nextCap);
                ifrom = ifrom == null ? new int[nextCap] : Arrays.copyOf(ifrom, nextCap);
                ito = ito == null ? new int[nextCap] : Arrays.copyOf(ito, nextCap);
            }
            kinds = kinds == null ? new byte[nextCap] : Arrays.copyOf(kinds, nextCap);
        }

        void add(long key, long from, long to, byte kind) {
            int idx = size;
            ensureCapacity(idx + 1);
            if (wide64) {
                lk[idx] = key;
                lfrom[idx] = from;
                lto[idx] = to;
            } else {
                ik[idx] = (int) key;
                ifrom[idx] = (int) from;
                ito[idx] = (int) to;
            }
            kinds[idx] = kind;
            size = idx + 1;
        }

        void appendAll(RecordVec other) {
            int n = other.size;
            if (n == 0) return;
            int pos = size;
            ensureCapacity(pos + n);
            if (wide64) {
                System.arraycopy(other.lk, 0, lk, pos, n);
                System.arraycopy(other.lfrom, 0, lfrom, pos, n);
                System.arraycopy(other.lto, 0, lto, pos, n);
            } else {
                System.arraycopy(other.ik, 0, ik, pos, n);
                System.arraycopy(other.ifrom, 0, ifrom, pos, n);
                System.arraycopy(other.ito, 0, ito, pos, n);
            }
            System.arraycopy(other.kinds, 0, kinds, pos, n);
            size = pos + n;
        }

        void clear() {
            size = 0;
        }

        void release() {
            size = 0;
            ik = null;
            ifrom = null;
            ito = null;
            lk = null;
            lfrom = null;
            lto = null;
            kinds = null;
        }

        long keyAt(int i) {
            return wide64 ? lk[i] : Integer.toUnsignedLong(ik[i]);
        }

        long fromAt(int i) {
            return wide64 ? lfrom[i] : Integer.toUnsignedLong(ifrom[i]);
        }

        long toAt(int i) {
            return wide64 ? lto[i] : Integer.toUnsignedLong(ito[i]);
        }

        void sort() {
            if (size <= 1) return;
            if (!wide64) {
                sortCompact();
                return;
            }
            sortWide();
        }

        private void sortCompact() {
            final int[] k = this.ik;
            final int[] f = this.ifrom;
            final int[] t = this.ito;
            final byte[] kd = this.kinds;
            int maxDepth = 2 * (31 - Integer.numberOfLeadingZeros(size));
            int[] loStack = new int[128];
            int[] hiStack = new int[128];
            int[] depthStack = new int[128];
            int sp = 0;
            loStack[sp] = 0;
            hiStack[sp] = size - 1;
            depthStack[sp] = maxDepth;
            sp++;

            while (sp > 0) {
                sp--;
                int lo = loStack[sp];
                int hi = hiStack[sp];
                int depth = depthStack[sp];
                while (hi - lo > 24) {
                    if (depth <= 0) {
                        heapSort(lo, hi);
                        lo = hi;
                        break;
                    }
                    depth--;
                    int mid = (lo + hi) >>> 1;
                    if (cmpCompact(k, f, t, kd, mid, lo) < 0) swapCompact(k, f, t, kd, lo, mid);
                    if (cmpCompact(k, f, t, kd, hi, lo) < 0) swapCompact(k, f, t, kd, lo, hi);
                    if (cmpCompact(k, f, t, kd, hi, mid) < 0) swapCompact(k, f, t, kd, mid, hi);
                    swapCompact(k, f, t, kd, lo, mid);

                    int pk = k[lo];
                    int pf = f[lo];
                    int pt = t[lo];
                    int pkd = kd[lo] & 0xFF;

                    int lt = lo;
                    int i = lo + 1;
                    int gt = hi;
                    while (i <= gt) {
                        int c = Integer.compareUnsigned(k[i], pk);
                        if (c == 0) {
                            c = Integer.compareUnsigned(f[i], pf);
                            if (c == 0) {
                                c = Integer.compareUnsigned(t[i], pt);
                                if (c == 0) c = Integer.compare(kd[i] & 0xFF, pkd);
                            }
                        }
                        if (c < 0) {
                            swapCompact(k, f, t, kd, lt++, i++);
                        } else if (c > 0) {
                            swapCompact(k, f, t, kd, i, gt--);
                        } else {
                            i++;
                        }
                    }

                    int leftLen = lt - lo;
                    int rightLen = hi - gt;
                    if (leftLen > rightLen) {
                        if (leftLen > 1) {
                            loStack[sp] = lo;
                            hiStack[sp] = lt - 1;
                            depthStack[sp] = depth;
                            sp++;
                        }
                        lo = gt + 1;
                    } else {
                        if (rightLen > 1) {
                            loStack[sp] = gt + 1;
                            hiStack[sp] = hi;
                            depthStack[sp] = depth;
                            sp++;
                        }
                        hi = lt - 1;
                    }
                }
                if (hi > lo) {
                    for (int i = lo + 1; i <= hi; i++) {
                        int vk = k[i], vf = f[i], vt = t[i];
                        byte vkd = kd[i];
                        int vkdU = vkd & 0xFF;
                        int j = i - 1;
                        while (j >= lo) {
                            int c = Integer.compareUnsigned(k[j], vk);
                            if (c == 0) {
                                c = Integer.compareUnsigned(f[j], vf);
                                if (c == 0) {
                                    c = Integer.compareUnsigned(t[j], vt);
                                    if (c == 0) c = Integer.compare(kd[j] & 0xFF, vkdU);
                                }
                            }
                            if (c <= 0) break;
                            k[j + 1] = k[j];
                            f[j + 1] = f[j];
                            t[j + 1] = t[j];
                            kd[j + 1] = kd[j];
                            j--;
                        }
                        k[j + 1] = vk;
                        f[j + 1] = vf;
                        t[j + 1] = vt;
                        kd[j + 1] = vkd;
                    }
                }
            }
        }

        private static int cmpCompact(int[] k, int[] f, int[] t, byte[] kd, int a, int b) {
            int c = Integer.compareUnsigned(k[a], k[b]);
            if (c != 0) return c;
            c = Integer.compareUnsigned(f[a], f[b]);
            if (c != 0) return c;
            c = Integer.compareUnsigned(t[a], t[b]);
            if (c != 0) return c;
            return Integer.compare(kd[a] & 0xFF, kd[b] & 0xFF);
        }

        private static void swapCompact(int[] k, int[] f, int[] t, byte[] kd, int a, int b) {
            int tk = k[a]; k[a] = k[b]; k[b] = tk;
            int tf = f[a]; f[a] = f[b]; f[b] = tf;
            int tt = t[a]; t[a] = t[b]; t[b] = tt;
            byte td = kd[a]; kd[a] = kd[b]; kd[b] = td;
        }

        private void sortWide() {
            int maxDepth = 2 * (31 - Integer.numberOfLeadingZeros(size));
            int[] loStack = new int[128];
            int[] hiStack = new int[128];
            int[] depthStack = new int[128];
            int sp = 0;
            loStack[sp] = 0;
            hiStack[sp] = size - 1;
            depthStack[sp] = maxDepth;
            sp++;

            while (sp > 0) {
                sp--;
                int lo = loStack[sp];
                int hi = hiStack[sp];
                int depth = depthStack[sp];
                while (hi - lo > 24) {
                    if (depth <= 0) {
                        heapSort(lo, hi);
                        lo = hi;
                        break;
                    }
                    depth--;
                    int mid = (lo + hi) >>> 1;
                    // Median-of-3 pivot into lo
                    if (compareIndices(mid, lo) < 0) swap(lo, mid);
                    if (compareIndices(hi, lo) < 0) swap(lo, hi);
                    if (compareIndices(hi, mid) < 0) swap(mid, hi);
                    swap(lo, mid);

                    // 3-way Dutch National Flag partition: [lo..lt-1] < pivot == [lt..gt] < [gt+1..hi]
                    long pk = keyAt(lo);
                    long pf = fromAt(lo);
                    long pt = toAt(lo);
                    byte pkind = kinds[lo];

                    int lt = lo;
                    int i = lo + 1;
                    int gt = hi;
                    while (i <= gt) {
                        int c = compareWithPivot(i, pk, pf, pt, pkind);
                        if (c < 0) {
                            swap(lt++, i++);
                        } else if (c > 0) {
                            swap(i, gt--);
                        } else {
                            i++;
                        }
                    }

                    // Push larger partition, iterate on smaller to guarantee O(log N) stack
                    int leftLen = lt - lo;
                    int rightLen = hi - gt;
                    if (leftLen > rightLen) {
                        if (leftLen > 1) {
                            loStack[sp] = lo;
                            hiStack[sp] = lt - 1;
                            depthStack[sp] = depth;
                            sp++;
                        }
                        lo = gt + 1;
                    } else {
                        if (rightLen > 1) {
                            loStack[sp] = gt + 1;
                            hiStack[sp] = hi;
                            depthStack[sp] = depth;
                            sp++;
                        }
                        hi = lt - 1;
                    }
                }
                if (hi > lo) {
                    insertionSort(lo, hi);
                }
            }
        }

        private void insertionSort(int lo, int hi) {
            for (int i = lo + 1; i <= hi; i++) {
                long k = keyAt(i);
                long f = fromAt(i);
                long t = toAt(i);
                byte kd = kinds[i];
                int j = i - 1;
                while (j >= lo && compareWithPivot(j, k, f, t, kd) > 0) {
                    copySlot(j, j + 1);
                    j--;
                }
                setSlot(j + 1, k, f, t, kd);
            }
        }

        private void heapSort(int lo, int hi) {
            int n = hi - lo + 1;
            for (int i = (n >>> 1) - 1; i >= 0; i--) {
                siftDownHeap(lo, i, n);
            }
            for (int end = n - 1; end > 0; end--) {
                swap(lo, lo + end);
                siftDownHeap(lo, 0, end);
            }
        }

        private void siftDownHeap(int base, int root, int len) {
            while (true) {
                int left = (root << 1) + 1;
                if (left >= len) return;
                int best = left;
                int right = left + 1;
                if (right < len && compareIndices(base + right, base + left) > 0) {
                    best = right;
                }
                if (compareIndices(base + root, base + best) >= 0) return;
                swap(base + root, base + best);
                root = best;
            }
        }

        private int compareIndices(int a, int b) {
            if (wide64) {
                int c = Long.compareUnsigned(lk[a], lk[b]);
                if (c != 0) return c;
                c = Long.compareUnsigned(lfrom[a], lfrom[b]);
                if (c != 0) return c;
                c = Long.compareUnsigned(lto[a], lto[b]);
                if (c != 0) return c;
                return Integer.compare(kinds[a] & 0xFF, kinds[b] & 0xFF);
            }
            int c = Integer.compareUnsigned(ik[a], ik[b]);
            if (c != 0) return c;
            c = Integer.compareUnsigned(ifrom[a], ifrom[b]);
            if (c != 0) return c;
            c = Integer.compareUnsigned(ito[a], ito[b]);
            if (c != 0) return c;
            return Integer.compare(kinds[a] & 0xFF, kinds[b] & 0xFF);
        }

        private int compareWithPivot(int idx, long pk, long pf, long pt, byte pkind) {
            int c = Long.compareUnsigned(keyAt(idx), pk);
            if (c != 0) return c;
            c = Long.compareUnsigned(fromAt(idx), pf);
            if (c != 0) return c;
            c = Long.compareUnsigned(toAt(idx), pt);
            if (c != 0) return c;
            return Integer.compare(kinds[idx] & 0xFF, pkind & 0xFF);
        }

        private void swap(int a, int b) {
            if (a == b) return;
            if (wide64) {
                long tk = lk[a]; lk[a] = lk[b]; lk[b] = tk;
                long tf = lfrom[a]; lfrom[a] = lfrom[b]; lfrom[b] = tf;
                long tt = lto[a]; lto[a] = lto[b]; lto[b] = tt;
            } else {
                int tk = ik[a]; ik[a] = ik[b]; ik[b] = tk;
                int tf = ifrom[a]; ifrom[a] = ifrom[b]; ifrom[b] = tf;
                int tt = ito[a]; ito[a] = ito[b]; ito[b] = tt;
            }
            byte td = kinds[a]; kinds[a] = kinds[b]; kinds[b] = td;
        }

        private void copySlot(int src, int dst) {
            if (wide64) {
                lk[dst] = lk[src];
                lfrom[dst] = lfrom[src];
                lto[dst] = lto[src];
            } else {
                ik[dst] = ik[src];
                ifrom[dst] = ifrom[src];
                ito[dst] = ito[src];
            }
            kinds[dst] = kinds[src];
        }

        private void setSlot(int dst, long k, long f, long t, byte kd) {
            if (wide64) {
                lk[dst] = k;
                lfrom[dst] = f;
                lto[dst] = t;
            } else {
                ik[dst] = (int) k;
                ifrom[dst] = (int) f;
                ito[dst] = (int) t;
            }
            kinds[dst] = kd;
        }
    }

    private static final class RunSpiller {
        private final Path tempDir;
        private final boolean wide64;
        private final int recordSize;
        private final String tag;
        private final RecordVec mem;
        private final List<Path> runFiles = new ArrayList<>();

        RunSpiller(Path tempDir, boolean wide64, String tag) {
            this.tempDir = tempDir;
            this.wide64 = wide64;
            this.recordSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;
            this.tag = tag;
            this.mem = new RecordVec(wide64, 4096);
        }

        void add(long key, long from, long to, byte kind) throws IOException {
            mem.add(key, from, to, kind);
            if (mem.size >= FLUSH_THRESHOLD) {
                flushMemRun();
            }
        }

        void appendAll(RecordVec chunk) throws IOException {
            if (chunk.size == 0) return;
            mem.appendAll(chunk);
            if (mem.size >= FLUSH_THRESHOLD) {
                flushMemRun();
            }
        }

        private void flushMemRun() throws IOException {
            if (mem.size == 0) return;
            mem.sort();
            Path run = Files.createTempFile(tempDir, ".ombx-run-" + tag + "-", ".tmp");
            runFiles.add(run);
            try (FileChannel ch = FileChannel.open(run,
                    StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.allocate(IO_BUFFER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
                writeVec(ch, buf, mem, null);
            }
            mem.clear();
        }

        long mergeInto(FileChannel destChannel, TopTargetTracker topTracker, BooleanSupplier cancelled) throws IOException {
            if (runFiles.isEmpty()) {
                if (mem.size == 0) return 0L;
                mem.sort();
                ByteBuffer outBuf = ByteBuffer.allocate(IO_BUFFER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
                long written = writeVec(destChannel, outBuf, mem, topTracker);
                mem.release();
                return written;
            }

            if (mem.size > 0) {
                mem.sort();
            }

            // Multi-pass reduction if run count exceeds MAX_MERGE_FANIN so open FDs stay strictly bounded
            while (runFiles.size() > MAX_MERGE_FANIN) {
                if (isCancelled(cancelled)) return 0L;
                List<Path> nextPass = new ArrayList<>();
                for (int i = 0; i < runFiles.size(); i += MAX_MERGE_FANIN) {
                    int end = Math.min(runFiles.size(), i + MAX_MERGE_FANIN);
                    List<Path> group = new ArrayList<>(runFiles.subList(i, end));
                    if (group.size() == 1) {
                        nextPass.add(group.getFirst());
                        continue;
                    }
                    Path merged = Files.createTempFile(tempDir, ".ombx-mrg-" + tag + "-", ".tmp");
                    nextPass.add(merged);
                    try (FileChannel mCh = FileChannel.open(merged,
                            StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                        mergeSources(group, null, mCh, null, cancelled);
                    }
                    for (Path old : group) {
                        try { Files.deleteIfExists(old); } catch (IOException ignored) {}
                    }
                }
                runFiles.clear();
                runFiles.addAll(nextPass);
            }

            long count = mergeSources(runFiles, mem.size > 0 ? mem : null, destChannel, topTracker, cancelled);
            mem.release();
            cleanup();
            return count;
        }

        private long mergeSources(List<Path> files, RecordVec memSorted, FileChannel outCh,
                                  TopTargetTracker topTracker, BooleanSupplier cancelled) throws IOException {
            int totalSources = files.size() + (memSorted != null ? 1 : 0);
            int readBufBytes = Math.max(16 * 1024, Math.min(128 * 1024, (8 * 1024 * 1024) / Math.max(1, totalSources)));
            readBufBytes -= (readBufBytes % recordSize);
            if (readBufBytes < recordSize) readBufBytes = recordSize;

            List<RunSource> opened = new ArrayList<>(totalSources);
            try {
                RunSource[] heap = new RunSource[totalSources];
                int heapSize = 0;

                for (Path f : files) {
                    FileRunSource src = new FileRunSource(f, wide64, readBufBytes);
                    opened.add(src);
                    if (src.advance()) {
                        heap[heapSize++] = src;
                    }
                }
                if (memSorted != null && memSorted.size > 0) {
                    MemRunSource msrc = new MemRunSource(memSorted);
                    opened.add(msrc);
                    if (msrc.advance()) {
                        heap[heapSize++] = msrc;
                    }
                }

                for (int i = (heapSize >>> 1) - 1; i >= 0; i--) {
                    siftDownSource(heap, i, heapSize);
                }

                ByteBuffer outBuf = ByteBuffer.allocate(IO_BUFFER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
                long written = 0L;
                while (heapSize > 0) {
                    if ((written & 0xFFFF) == 0 && isCancelled(cancelled)) return written;
                    RunSource top = heap[0];
                    if (outBuf.remaining() < recordSize) {
                        outBuf.flip();
                        writeFully(outCh, outBuf);
                        outBuf.clear();
                    }
                    putRecord(outBuf, top.curKey, top.curFrom, top.curTo, top.curKind, wide64);
                    if (topTracker != null) {
                        topTracker.accept(top.curKey, top.curFrom, top.curKind);
                    }
                    written++;
                    if (top.advance()) {
                        siftDownSource(heap, 0, heapSize);
                    } else {
                        heap[0] = heap[--heapSize];
                        heap[heapSize] = null;
                        if (heapSize > 0) {
                            siftDownSource(heap, 0, heapSize);
                        }
                    }
                }
                if (outBuf.position() > 0) {
                    outBuf.flip();
                    writeFully(outCh, outBuf);
                    outBuf.clear();
                }
                return written;
            } finally {
                for (RunSource src : opened) {
                    src.close();
                }
            }
        }

        private long writeVec(FileChannel ch, ByteBuffer buf, RecordVec vec, TopTargetTracker topTracker) throws IOException {
            int n = vec.size;
            buf.clear();
            for (int i = 0; i < n; i++) {
                if (buf.remaining() < recordSize) {
                    buf.flip();
                    writeFully(ch, buf);
                    buf.clear();
                }
                long k = vec.keyAt(i);
                long f = vec.fromAt(i);
                long t = vec.toAt(i);
                byte kd = vec.kinds[i];
                putRecord(buf, k, f, t, kd, wide64);
                if (topTracker != null) {
                    topTracker.accept(k, f, kd);
                }
            }
            if (buf.position() > 0) {
                buf.flip();
                writeFully(ch, buf);
                buf.clear();
            }
            return n;
        }

        void cleanup() {
            for (Path f : runFiles) {
                try { Files.deleteIfExists(f); } catch (IOException ignored) {}
            }
            runFiles.clear();
        }
    }

    private abstract static class RunSource {
        long curKey;
        long curFrom;
        long curTo;
        byte curKind;

        abstract boolean advance() throws IOException;
        abstract void close();
    }

    private static final class MemRunSource extends RunSource {
        private final RecordVec vec;
        private int idx;

        MemRunSource(RecordVec vec) {
            this.vec = vec;
        }

        @Override
        boolean advance() {
            if (idx >= vec.size) return false;
            curKey = vec.keyAt(idx);
            curFrom = vec.fromAt(idx);
            curTo = vec.toAt(idx);
            curKind = vec.kinds[idx];
            idx++;
            return true;
        }

        @Override
        void close() {}
    }

    private static final class FileRunSource extends RunSource {
        private final FileChannel ch;
        private final boolean wide64;
        private final int recordSize;
        private final ByteBuffer buf;

        FileRunSource(Path file, boolean wide64, int bufBytes) throws IOException {
            this.ch = FileChannel.open(file, StandardOpenOption.READ);
            this.wide64 = wide64;
            this.recordSize = wide64 ? WIDE_RECORD_SIZE : COMPACT_RECORD_SIZE;
            this.buf = ByteBuffer.allocate(bufBytes).order(ByteOrder.LITTLE_ENDIAN);
            this.buf.limit(0);
        }

        @Override
        boolean advance() throws IOException {
            if (buf.remaining() < recordSize) {
                buf.compact();
                while (buf.hasRemaining()) {
                    int n = ch.read(buf);
                    if (n < 0) break;
                }
                buf.flip();
                if (buf.remaining() < recordSize) return false;
            }
            if (wide64) {
                curKey = buf.getLong();
                curFrom = buf.getLong();
                curTo = buf.getLong();
                curKind = (byte) buf.getInt();
            } else {
                curKey = Integer.toUnsignedLong(buf.getInt());
                curFrom = Integer.toUnsignedLong(buf.getInt());
                curTo = Integer.toUnsignedLong(buf.getInt());
                curKind = (byte) buf.getInt();
            }
            return true;
        }

        @Override
        void close() {
            try { ch.close(); } catch (IOException ignored) {}
        }
    }

    private static void siftDownSource(RunSource[] heap, int root, int size) {
        RunSource item = heap[root];
        int half = size >>> 1;
        while (root < half) {
            int child = (root << 1) + 1;
            RunSource best = heap[child];
            int right = child + 1;
            if (right < size && compareSource(heap[right], best) < 0) {
                child = right;
                best = heap[right];
            }
            if (compareSource(item, best) <= 0) break;
            heap[root] = best;
            root = child;
        }
        heap[root] = item;
    }

    private static int compareSource(RunSource a, RunSource b) {
        int c = Long.compareUnsigned(a.curKey, b.curKey);
        if (c != 0) return c;
        c = Long.compareUnsigned(a.curFrom, b.curFrom);
        if (c != 0) return c;
        c = Long.compareUnsigned(a.curTo, b.curTo);
        if (c != 0) return c;
        return Integer.compare(a.curKind & 0xFF, b.curKind & 0xFF);
    }

    private static void putRecord(ByteBuffer buf, long key, long from, long to, byte kind, boolean wide64) {
        if (wide64) {
            buf.putLong(key);
            buf.putLong(from);
            buf.putLong(to);
            buf.putInt(kind & 0xFF);
        } else {
            buf.putInt((int) key);
            buf.putInt((int) from);
            buf.putInt((int) to);
            buf.putInt(kind & 0xFF);
        }
    }

    // ---- Low-level Binary & I/O Utilities ----

    private static boolean isStrictlyAscending(List<Image.Range> ranges) {
        for (int i = 1; i < ranges.size(); i++) {
            if (Long.compareUnsigned(ranges.get(i - 1).start(), ranges.get(i).start()) >= 0) {
                return false;
            }
        }
        return true;
    }

    private static long streamVec(FileChannel ch, ByteBuffer buf, RecordVec vec, boolean wide64, int recSize) throws IOException {
        int n = vec.size;
        if (n == 0) return 0L;
        if (wide64) {
            long[] k = vec.lk, f = vec.lfrom, t = vec.lto;
            byte[] kd = vec.kinds;
            for (int i = 0; i < n; i++) {
                if (buf.remaining() < recSize) {
                    buf.flip();
                    writeFully(ch, buf);
                    buf.clear();
                }
                buf.putLong(k[i]);
                buf.putLong(f[i]);
                buf.putLong(t[i]);
                buf.putInt(kd[i] & 0xFF);
            }
        } else {
            int[] k = vec.ik, f = vec.ifrom, t = vec.ito;
            byte[] kd = vec.kinds;
            for (int i = 0; i < n; i++) {
                if (buf.remaining() < recSize) {
                    buf.flip();
                    writeFully(ch, buf);
                    buf.clear();
                }
                buf.putInt(k[i]);
                buf.putInt(f[i]);
                buf.putInt(t[i]);
                buf.putInt(kd[i] & 0xFF);
            }
        }
        return n;
    }

    private static boolean needsWide64(Image image) {
        long u32Max = 0xFFFF_FFFFL;
        for (var r : image.ranges()) {
            if (r.start() < 0 || Long.compareUnsigned(r.end(), u32Max) > 0) return true;
        }
        for (var s : image.sections()) {
            if (s.rva() < 0 || Long.compareUnsigned(s.virtualEnd(), u32Max) > 0) return true;
        }
        return false;
    }

    private static byte[] parseSha256(String hex) {
        if (hex == null || hex.length() != 64) return null;
        for (int i = 0; i < 64; i++) {
            char c = hex.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return null;
        }
        return HexFormat.of().parseHex(hex);
    }

    private static boolean isCancelled(BooleanSupplier cancelled) {
        return cancelled != null && cancelled.getAsBoolean();
    }

    private static long sext(long v, int bits) {
        int s = 64 - bits;
        return (v << s) >> s;
    }

    private static int readLeInt(byte[] data, int off) {
        return (data[off] & 0xFF)
            | ((data[off + 1] & 0xFF) << 8)
            | ((data[off + 2] & 0xFF) << 16)
            | ((data[off + 3] & 0xFF) << 24);
    }

    private static long readLeLong(byte[] data, int off) {
        return Integer.toUnsignedLong(readLeInt(data, off))
            | (Integer.toUnsignedLong(readLeInt(data, off + 4)) << 32);
    }

    private static void readFully(FileChannel ch, ByteBuffer dst, long position) throws IOException {
        long pos = position;
        while (dst.hasRemaining()) {
            int n = ch.read(dst, pos);
            if (n < 0) throw new EOFException("Unexpected EOF at offset " + pos);
            pos += n;
        }
    }

    private static void writeFully(FileChannel ch, ByteBuffer src) throws IOException {
        while (src.hasRemaining()) {
            ch.write(src);
        }
    }

    private static void moveReplace(Path src, Path dst) throws IOException {
        try {
            Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException | AccessDeniedException ex) {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static IntelFormatter newFormatter() {
        var fmt = new IntelFormatter();
        var options = fmt.getOptions();
        options.setHexPrefix("0x");
        options.setHexSuffix("");
        options.setSpaceAfterOperandSeparator(true);
        options.setBranchLeadingZeros(false);
        options.setUppercaseHex(false);
        options.setShowBranchSize(false);
        options.setRipRelativeAddresses(true);
        return fmt;
    }
}
