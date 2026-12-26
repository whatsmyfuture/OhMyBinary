package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

final class Analysis {
    record Ref(long from, long to, String kind) {}
    final Image image;
    final Symbols symbols;
    final Notebook book;
    final Types types;
    volatile List<RttiScanner.VTableInfo> vtables = List.of();
    volatile List<FlirtMatcher.Hit> flirtHits = List.of();
    volatile Map<Long, CppEhParser.FuncEhInfo> cppEh = Map.of();
    volatile GoRustMetadata.Report goRust = new GoRustMetadata.Report(false, null, -1, false, List.of(), List.of(), false, null, List.of(), List.of());
    volatile DwarfReader.DwarfData dwarf = DwarfReader.EMPTY;
    final Catalog catalog = new Catalog();
    final Map<Long, List<Ref>> incoming = new ConcurrentHashMap<>(), outgoing = new ConcurrentHashMap<>();
    final Map<Long, List<Ref>> dataIncoming = new ConcurrentHashMap<>();
    final List<Image.Range> ordered;
    volatile DiskXrefStore diskXrefs;
    volatile long totalXrefCount;
    volatile boolean partial;
    volatile int count;
    volatile boolean indexing;
    volatile int indexDone;
    volatile int indexTotal;
    volatile boolean cancelled;

    static final int MAX_LISTING_CACHE = 64;
    static final int MAX_FLOW_CACHE = 64;
    static final int MAX_SCAN_BYTES = 32 * 1024 * 1024;
    static final int MAX_XREFS = 400_000;
    static final int MAX_REFS_PER_TARGET = 4_096;
    static final int DISK_XREF_FUNC_THRESHOLD = 15_000;

    // On-demand LRU caches for Listing & Flow so large binaries stay bounded & instant on tab/navigation switches
    private final Map<Long, Listing> listingCache = Collections.synchronizedMap(new LinkedHashMap<>(MAX_LISTING_CACHE, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<Long, Listing> e) { return size() > MAX_LISTING_CACHE; }
    });
    private final Map<Long, Flow> flowCache = Collections.synchronizedMap(new LinkedHashMap<>(MAX_FLOW_CACHE, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<Long, Flow> e) { return size() > MAX_FLOW_CACHE; }
    });

    /** Synchronous analysis (used by CLI, MCP, and automated tests). */
    Analysis(Image image) {
        this(image, false, null, null);
    }

    /**
     * Create an Analysis with optional non-blocking background incremental indexing for huge (50-200 MB+) binaries:
     * returns immediately so the IDE can render Functions/Disassembly/Graph/Pseudocode while XREFs/RTTI/FLIRT/Strings
     * stream in concurrently on a daemon worker thread.
     */
    static Analysis openAsync(Image image, Runnable onProgress, Runnable onComplete) {
        boolean shouldAsync = image.data().length >= 512 * 1024 || image.ranges().size() >= 150;
        return new Analysis(image, shouldAsync, onProgress, onComplete);
    }

    static Analysis openForceAsync(Image image, Runnable onProgress, Runnable onComplete) {
        return new Analysis(image, true, onProgress, onComplete);
    }

    private Analysis(Image image, boolean asyncIndex, Runnable onProgress, Runnable onComplete) {
        this.image = image;
        this.types = new Types(image.bits() == 32 ? 4 : 8);
        symbols = new Symbols(image);
        book = new Notebook(image, symbols);
        book.customStructs.values().forEach(src -> { try { types.define(src); } catch (IllegalArgumentException ignored) {} });
        book.customEnums.values().forEach(src -> { try { types.defineEnum(src); } catch (IllegalArgumentException ignored) {} });
        List<Image.Range> sorted = new ArrayList<>(image.ranges());
        sorted.sort(Comparator.comparingInt(r -> r.contains(image.entry()) ? 0 :
            r.start() == symbols.main ? 1 : r.start() == symbols.rust ? 2 :
            !symbols.reason(r.start()).isBlank() ? 3 :
            r.origin() == Image.Origin.DISCOVERED ? 4 : 5));
        ordered = List.copyOf(sorted);

        // Check persistent disk index cache (`~/.ohmybinary/cache/<sha256>.ombidx` + `.ombx` exhaustive disk XREFs)
        var cachePath = IndexCache.cacheFile(image);
        var diskPath = DiskXrefStore.storeFile(image);
        boolean preferDiskXrefs = diskPath != null && shouldUseDiskXrefs();
        var cached = IndexCache.load(cachePath, image);
        if (cached != null) {
            vtables = cached.vtables();
            flirtHits = cached.flirtHits();
            cppEh = image.format() == Image.Format.PE && image.bits() == 64 ? CppEhParser.scanAll(image, symbols, vtables) : Map.of();
            goRust = GoRustMetadata.scan(image, symbols, vtables);
            dwarf = DwarfReader.parse(image);
            applyAutoSymbols();
            DiskXrefStore openedDisk = diskPath != null ? DiskXrefStore.openIfValid(diskPath, image) : null;
            if (openedDisk != null) {
                diskXrefs = openedDisk;
                totalXrefCount = openedDisk.totalXrefs();
                count = (int) Math.min(Integer.MAX_VALUE, totalXrefCount);
                partial = !openedDisk.isComplete();
            } else if (!preferDiskXrefs) {
                cached.incoming().forEach((k, v) -> incoming.put(k, Collections.synchronizedList(new ArrayList<>(v))));
                cached.outgoing().forEach((k, v) -> outgoing.put(k, Collections.synchronizedList(new ArrayList<>(v))));
                cached.dataIncoming().forEach((k, v) -> dataIncoming.put(k, Collections.synchronizedList(new ArrayList<>(v))));
                count = cached.count();
                totalXrefCount = count;
                partial = cached.partial();
            }
            catalog.strings.addAll(cached.strings());
            catalog.imports.addAll(cached.imports());
            if (openedDisk != null || !preferDiskXrefs) {
                TypePropagator.propagateWholeProgram(this);
                if (onComplete != null) onComplete.run();
                return;
            }
        }

        List<Image.Range> toScan = preferDiskXrefs ? List.of() : selectScanRanges();
        indexTotal = preferDiskXrefs ? (int) ordered.stream().filter(r -> r.origin() != Image.Origin.GAP).count() : toScan.size();
        if (asyncIndex && (preferDiskXrefs || !toScan.isEmpty())) {
            indexing = true;
            Thread worker = new Thread(() -> {
                try {
                    runIndexPipeline(toScan, cachePath, preferDiskXrefs ? diskPath : null, onProgress);
                } finally {
                    indexing = false;
                    if (!cancelled && onComplete != null) onComplete.run();
                }
            }, "omb-bg-indexer");
            worker.setDaemon(true);
            worker.start();
        } else {
            runIndexPipeline(toScan, cachePath, preferDiskXrefs ? diskPath : null, null);
            if (onComplete != null) onComplete.run();
        }
    }

    void cancelIndexing() {
        cancelled = true;
        closeDiskStore();
    }

    void closeDiskStore() {
        DiskXrefStore s = diskXrefs;
        diskXrefs = null;
        if (s != null) s.close();
    }

    boolean isDiskBackedXrefs() {
        DiskXrefStore s = diskXrefs;
        return s != null && s.isOpen();
    }

    long xrefCount() {
        return totalXrefCount > 0 ? totalXrefCount : count;
    }

    List<Ref> incomingRefs(long targetRva) {
        DiskXrefStore s = diskXrefs;
        if (s != null && s.isOpen()) return s.incoming(targetRva);
        return incoming.getOrDefault(targetRva, List.of());
    }

    List<Ref> outgoingRefs(long funcStartRva) {
        DiskXrefStore s = diskXrefs;
        if (s != null && s.isOpen()) return s.outgoing(funcStartRva);
        return outgoing.getOrDefault(funcStartRva, List.of());
    }

    List<Ref> dataIncomingRefs(long dataRva) {
        DiskXrefStore s = diskXrefs;
        if (s != null && s.isOpen()) return s.dataIncoming(dataRva);
        return dataIncoming.getOrDefault(dataRva, List.of());
    }

    List<Ref> incomingOrDataRefs(long rva) {
        var in = incomingRefs(rva);
        return !in.isEmpty() ? in : dataIncomingRefs(rva);
    }

    int incomingRefCount(long targetRva) {
        DiskXrefStore s = diskXrefs;
        if (s != null && s.isOpen()) return s.incomingCount(targetRva);
        return incoming.getOrDefault(targetRva, List.of()).size();
    }

    private boolean shouldUseDiskXrefs() {
        if (ordered.size() >= DISK_XREF_FUNC_THRESHOLD) return true;
        long totalBytes = 0;
        for (var r : ordered) {
            if (r.origin() == Image.Origin.GAP || r.origin() == Image.Origin.EXAMPLE) continue;
            totalBytes += r.size();
            if (totalBytes > MAX_SCAN_BYTES) return true;
        }
        return false;
    }

    private List<Image.Range> selectScanRanges() {
        List<Image.Range> toScan = new ArrayList<>();
        int scanned = 0;
        for (var r : ordered) {
            if (r.origin() == Image.Origin.GAP) continue;
            if ((scanned += r.size()) > MAX_SCAN_BYTES) { partial = true; break; }
            toScan.add(r);
        }
        return toScan;
    }

    private void runIndexPipeline(List<Image.Range> toScan, java.nio.file.Path cachePath,
                                  java.nio.file.Path diskPath, Runnable onProgress) {
        if (cancelled) return;
        vtables = image.format() == Image.Format.PE ? RttiScanner.scan(image, symbols) : List.of();
        if (cancelled) return;
        flirtHits = new FlirtMatcher().scan(image);
        if (cancelled) return;
        cppEh = image.format() == Image.Format.PE && image.bits() == 64 ? CppEhParser.scanAll(image, symbols, vtables) : Map.of();
        goRust = GoRustMetadata.scan(image, symbols, vtables);
        dwarf = DwarfReader.parse(image);
        applyAutoSymbols();
        if (onProgress != null) onProgress.run();

        if (diskPath != null) {
            DiskXrefStore opened = DiskXrefStore.openIfValid(diskPath, image);
            if (opened == null) {
                try {
                    opened = DiskXrefStore.build(diskPath, image, symbols, catalog, () -> cancelled, (done, xrefs) -> {
                        indexDone = done;
                        totalXrefCount = xrefs;
                        count = (int) Math.min(Integer.MAX_VALUE, xrefs);
                        if (onProgress != null) onProgress.run();
                    });
                } catch (java.io.IOException ignored) {
                    opened = null;
                }
            }
            if (opened != null && !cancelled) {
                diskXrefs = opened;
                totalXrefCount = opened.totalXrefs();
                count = (int) Math.min(Integer.MAX_VALUE, totalXrefCount);
                partial = !opened.isComplete();
                catalog.finish(image, symbols.pe);
                TypePropagator.propagateWholeProgram(this);
                if (cachePath != null) {
                    try { IndexCache.save(cachePath, image, this); } catch (java.io.IOException ignored) {}
                }
                return;
            }
            if (toScan.isEmpty()) toScan = selectScanRanges();
        }

        record CatalogHit(long target, long rva, String asm) {}
        record FuncScan(long start, List<CatalogHit> hits, List<Ref> codeOut, List<Ref> dataOut) {}

        int batchSize = 64;
        for (int b0 = 0; b0 < toScan.size() && !cancelled; b0 += batchSize) {
            int b1 = Math.min(toScan.size(), b0 + batchSize);
            List<Image.Range> batch = toScan.subList(b0, b1);
            List<FuncScan> results = batch.parallelStream().map(r -> {
                if (cancelled) return new FuncScan(r.start(), List.of(), List.of(), List.of());
                var lines = Listing.decode(image, r).rows();
                List<CatalogHit> hits = new ArrayList<>();
                List<Ref> codeOut = new ArrayList<>();
                List<Ref> dataOut = new ArrayList<>();
                for (var line : lines) {
                    long catTarget = line.relative();
                    if (catTarget == -1 && line.call()) catTarget = symbols.importSlot(line);
                    if (catTarget >= 0 && hits.size() < MAX_REFS_PER_TARGET) {
                        hits.add(new CatalogHit(catTarget, line.rva(), line.asm()));
                    }
                    if (line.target() != -1 && (line.call() || line.branch()) && codeOut.size() < MAX_REFS_PER_TARGET) {
                        var dst = image.at(line.target());
                        if (dst != null) {
                            codeOut.add(new Ref(line.rva(), line.target(), line.call() ? "call" : "jump"));
                        }
                    }
                    if (line.relative() != -1) {
                        long rel = line.relative();
                        var dstCode = image.at(rel);
                        if (dstCode != null && (line.op().equals("lea") || line.op().equals("adr") || line.op().equals("adrp"))) {
                            if (codeOut.size() < MAX_REFS_PER_TARGET) codeOut.add(new Ref(line.rva(), rel, "addr"));
                        } else if (image.sectionAt(rel) != null && !line.call() && !line.branch()) {
                            String kind = (line.op().equals("lea") || line.op().equals("adr") || line.op().equals("adrp")) ? "data" : "mem";
                            if (dataOut.size() < MAX_REFS_PER_TARGET) dataOut.add(new Ref(line.rva(), rel, kind));
                        }
                    }
                }
                return new FuncScan(r.start(), hits, codeOut, dataOut);
            }).toList();

            for (var fs : results) {
                if (cancelled || count >= MAX_XREFS) { if (count >= MAX_XREFS) partial = true; break; }
                for (var hit : fs.hits) catalog.observe(hit.target(), hit.rva(), hit.asm());
                for (var ref : fs.codeOut) {
                    if (count >= MAX_XREFS) { partial = true; break; }
                    var dst = image.at(ref.to());
                    if (dst != null) {
                        addBounded(outgoing, fs.start, ref);
                        addBounded(incoming, dst.start(), ref);
                        count++;
                    }
                }
                for (var ref : fs.dataOut) {
                    if (count >= MAX_XREFS) { partial = true; break; }
                    addBounded(outgoing, fs.start, ref);
                    addBounded(dataIncoming, ref.to(), ref);
                    count++;
                }
            }
            indexDone = b1;
            if (onProgress != null) onProgress.run();
        }
        if (cancelled) return;

        // Scan data sections (.rdata / .data) for aligned pointers to known function starts (VTables / callbacks)
        scanDataPointers();
        totalXrefCount = count;
        catalog.finish(image, symbols.pe);
        TypePropagator.propagateWholeProgram(this);
        if (!cancelled && cachePath != null) {
            try { IndexCache.save(cachePath, image, this); } catch (java.io.IOException ignored) {}
        }
    }

    private void applyAutoSymbols() {
        for (var vt : vtables) {
            String vtLabel = vt.subobjectOffset() > 0
                ? ("vftable_" + vt.className() + "_off_" + Integer.toHexString(vt.subobjectOffset()))
                : ("vftable_" + vt.className());
            symbols.identifyData(vt.vtableRva(), vtLabel);
            for (int i = 0; i < vt.methods().size(); i++) {
                symbols.identifySoft(vt.methods().get(i), vt.className() + "::vfunc_" + i,
                    vt.multipleInheritance() ? "MSVC C++ Multi-Inheritance RTTI VTable" : "MSVC C++ RTTI VTable");
            }
            try { types.registerVTable(vt, symbols); } catch (IllegalArgumentException ignored) {}
        }
        for (var fh : flirtHits) {
            symbols.identifySoft(fh.rva(), fh.name(), "FLIRT: " + fh.category());
        }
        if (goRust != null) {
            for (var gf : goRust.goFuncs()) {
                symbols.identifySoft(gf.rva(), gf.name(), goRust.garbleSuspected() ? "Go pclntab (Garble fallback)" : "Go pclntab");
            }
            for (var rv : goRust.rustVTables()) {
                symbols.identifyData(rv.vtableRva(), rv.inferredLabel());
            }
        }
        if (cppEh != null) {
            for (var eh : cppEh.values()) {
                for (var act : eh.unwindMap()) {
                    if (act.actionFuncletRva() > 0 && act.actionFuncletRva() != eh.funcRva()) {
                        symbols.identifySoft(act.actionFuncletRva(),
                            "unwind_%08X_s%d".formatted(eh.funcRva(), act.state()),
                            "MSVC C++ EH" + eh.version() + " Unwind Funclet");
                    }
                }
            }
        }
        if (dwarf != null && dwarf.cuCount() > 0) {
            for (var e : dwarf.functions().entrySet()) {
                symbols.applyDwarfSymbol(e.getKey(), e.getValue());
            }
            for (var e : dwarf.funcSignatures().entrySet()) {
                book.signatures.putIfAbsent(e.getKey(), e.getValue());
            }
            for (var e : dwarf.funcLocals().entrySet()) {
                var map = book.locals.computeIfAbsent(e.getKey(), k -> new TreeMap<>());
                for (var le : e.getValue().entrySet()) map.putIfAbsent(le.getKey(), le.getValue());
            }
            for (String sd : dwarf.structDefs()) {
                try { types.define(sd); } catch (IllegalArgumentException ignored) {}
            }
            for (String ed : dwarf.enumDefs()) {
                try { types.defineEnum(ed); } catch (IllegalArgumentException ignored) {}
            }
        }
    }

    private void addBounded(Map<Long, List<Ref>> map, long key, Ref ref) {
        var list = map.computeIfAbsent(key, k -> Collections.synchronizedList(new ArrayList<>()));
        synchronized (list) {
            if (list.size() < MAX_REFS_PER_TARGET) list.add(ref);
            else partial = true;
        }
    }

    int listingCacheSize() { return listingCache.size(); }
    int flowCacheSize() { return flowCache.size(); }

    Listing listing(Image.Range range) {
        return listingCache.computeIfAbsent(range.start(), k -> Listing.decode(image, range));
    }

    Flow flow(Image.Range range) {
        return flowCache.computeIfAbsent(range.start(), k -> Flow.build(listing(range), image));
    }

    private void scanDataPointers() {
        if (image.ranges().isEmpty() || image.ranges().getFirst().origin() == Image.Origin.EXAMPLE) return;
        int stride = image.bits() == 64 ? 8 : 4;
        var buf = ByteBuffer.wrap(image.data()).order(ByteOrder.LITTLE_ENDIAN);
        for (var sec : image.sections()) {
            if (cancelled || count >= MAX_XREFS) { if (count >= MAX_XREFS) partial = true; break; }
            if (sec.executable() || !sec.readable() || sec.rawSize() < stride) continue;
            int limit = Math.min(sec.rawSize(), 8 * 1024 * 1024);
            for (int off = 0; off + stride <= limit; off += stride) {
                if (cancelled || count >= MAX_XREFS) { if (count >= MAX_XREFS) partial = true; break; }
                int filePos = sec.rawOffset() + off;
                if (filePos + stride > image.data().length) break;
                long ptrVa = stride == 8 ? buf.getLong(filePos) : Integer.toUnsignedLong(buf.getInt(filePos));
                if (ptrVa <= image.base()) continue;
                long targetRva = ptrVa - image.base();
                if (symbols.isFunction(targetRva)) {
                    long fromRva = sec.rva() + off;
                    Ref ref = new Ref(fromRva, targetRva, "ptr");
                    addBounded(incoming, targetRva, ref);
                    count++;
                }
            }
        }
    }

    String describe(long rva) {
        var r = image.at(rva);
        if (r != null) {
            if (r.start() == rva) return symbols.name(rva);
            return symbols.name(r.start()) + "+0x" + Long.toHexString(rva - r.start());
        }
        var sec = image.sectionAt(rva);
        if (sec != null) {
            String hint = symbols.stringHint(rva);
            return sec.name() + " " + symbols.name(rva) + (hint != null ? " " + hint : "");
        }
        return symbols.name(rva);
    }
}
