package omb;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/**
 * Automated version compatibility, transactional DB recovery, Notes undo/redo + save-error,
 * pinnable XREF filter, and bounded Analysis index cache verification.
 */
final class CompatibilityChecks {
    private CompatibilityChecks() {}

    private static void expect(boolean ok, String why) {
        if (!ok) throw new AssertionError(why);
    }

    static void verify(Analysis data) throws Exception {
        verifyLegacyNotebookAndCorruption(data.image);
        verifyProjectDbAtomicityAndRollback(data.image);
        verifyBoundedAnalysisCache(data);
        System.out.println("PASS compatibility & failure-recovery: legacy Notebook v0.9, atomic .ombdb, zero-mutation corrupt rollback, bounded LRU cache");
    }

    static void exerciseUi(Studio ui, Path folder, String theme) throws Exception {
        if (!theme.equals("dark")) return;
        verifyNotesUndoRedo(ui);
        verifyPinnableXrefs(ui, folder);
        verifyNotesSaveErrorSurface(ui.image);
        System.out.println("PASS UI reliability: Notes undo/redo + save-error banner + pinnable XREF search/kind filter");
    }

    private static void verifyLegacyNotebookAndCorruption(Image image) throws Exception {
        Path dir = Files.createTempDirectory("omb-nb-compat-");
        String prevProp = System.getProperty("omb.projects");
        try {
            long firstFn = image.ranges().stream().filter(Image.Range::isFunction).findFirst().orElseThrow().start();
            Path nbFile = dir.resolve(image.hash() + ".properties");

            // 1. Legacy v0.9 notebook properties file (no 1.0 keys, version=0.9)
            String legacy = String.join("\n",
                "#OhMyBinary 0.9",
                "version=0.9",
                "sha256=" + image.hash(),
                "name." + Long.toHexString(firstFn) + "=legacy_v09_fn",
                "note." + Long.toHexString(firstFn) + "=legacy note from 0.9",
                "star." + Long.toHexString(firstFn) + "=1",
                "last." + Long.toHexString(firstFn) + "=0",
                "");
            Files.writeString(nbFile, legacy, StandardCharsets.UTF_8);

            System.setProperty("omb.projects", dir.toString());
            Analysis loaded = new Analysis(image);
            expect(loaded.book.problem() == null, "Legacy 0.9 notebook rejected: " + loaded.book.problem());
            expect("legacy_v09_fn".equals(loaded.symbols.name(firstFn)), "Legacy 0.9 symbol name lost");
            expect("legacy note from 0.9".equals(loaded.book.comments.get(firstFn)), "Legacy 0.9 comment lost");
            expect(loaded.book.stars.contains(firstFn), "Legacy 0.9 bookmark lost");
            expect(loaded.book.last != null && loaded.book.last.rva() == firstFn, "Legacy 0.9 last position lost");

            // Saving upgrades cleanly to version=1 without losing data
            loaded.book.save(new Notebook.Position(firstFn, 4));
            String upgraded = Files.readString(nbFile, StandardCharsets.UTF_8);
            expect(upgraded.contains("version=1") && upgraded.contains("legacy_v09_fn"), "Notebook save upgrade failed");

            // 2. Corrupted / unsupported future version notebook must block safely without overwriting original bytes!
            String corrupt = "version=99\nsha256=" + image.hash() + "\nnote." + Long.toHexString(firstFn) + "=bad\n";
            Files.writeString(nbFile, corrupt, StandardCharsets.UTF_8);
            Analysis blocked = new Analysis(image);
            expect(blocked.book.problem() != null, "Corrupt version=99 notebook was not flagged");
            expect(blocked.book.comments.isEmpty() && blocked.book.stars.isEmpty(), "Blocked notebook leaked partial state");
            boolean saveRejected = false;
            try {
                blocked.book.save(new Notebook.Position(firstFn, 0));
            } catch (IOException expected) {
                saveRejected = true;
            }
            expect(saveRejected, "Blocked notebook allowed overwriting corrupt file");
            expect(corrupt.equals(Files.readString(nbFile, StandardCharsets.UTF_8)), "Corrupt notebook file was modified on disk");
        } finally {
            if (prevProp == null) System.clearProperty("omb.projects");
            else System.setProperty("omb.projects", prevProp);
            deleteTree(dir);
        }
    }

    private static void verifyProjectDbAtomicityAndRollback(Image image) throws Exception {
        Path dir = Files.createTempDirectory("omb-db-atomic-");
        String prevProp = System.getProperty("omb.projects");
        try {
            System.setProperty("omb.projects", "");
            long fn = image.ranges().stream().filter(Image.Range::isFunction).findFirst().orElseThrow().start();

            Analysis src = new Analysis(image);
            src.symbols.rename(fn, "atomic_export_fn");
            src.book.comment(fn, "atomic comment");
            src.book.stars.add(fn);
            src.book.blockColors.put(fn, "blue");

            Path db = dir.resolve("project.ombdb");
            var st = ProjectDb.save(db, src);
            expect(st.symbols() == 1 && st.comments() == 1 && Files.isRegularFile(db), "Atomic DB export failed");
            // Ensure no leftover temp files remain in target directory
            try (var ls = Files.list(dir)) {
                expect(ls.count() == 1, "Leftover temporary files remained after atomic ProjectDb.save");
            }

            // Prepare a live target Analysis with sentinel state that MUST survive any failed import untouched!
            Analysis target = new Analysis(image);
            target.symbols.rename(fn, "sentinel_keep_me");
            target.book.comment(fn, "sentinel_note");
            target.book.stars.add(fn);

            byte[] validBytes = Files.readAllBytes(db);

            // Case A: Truncated .ombdb
            Path trunc = dir.resolve("truncated.ombdb");
            Files.write(trunc, Arrays.copyOf(validBytes, Math.max(4, validBytes.length / 2)));
            expectLoadFailsUnchanged(trunc, target, fn, "truncated");

            // Case B: Bit-flipped GZIP payload (CRC corruption)
            Path flipped = dir.resolve("flipped.ombdb");
            byte[] bad = validBytes.clone();
            bad[bad.length - 5] ^= 0x55;
            Files.write(flipped, bad);
            expectLoadFailsUnchanged(flipped, target, fn, "CRC-corrupted");

            // Case C: Wrong magic
            Path badMagic = dir.resolve("badmagic.ombdb");
            writeGzip(badMagic, out -> {
                out.writeUTF("NOTOMBDB");
                out.writeUTF(image.hash());
                out.writeUTF(image.name());
            });
            expectLoadFailsUnchanged(badMagic, target, fn, "bad-magic");

            // Case D: Wrong SHA-256 hash
            Path badHash = dir.resolve("badhash.ombdb");
            writeGzip(badHash, out -> {
                out.writeUTF("OMBDB001");
                out.writeUTF("0".repeat(64));
                out.writeUTF("other.exe");
            });
            expectLoadFailsUnchanged(badHash, target, fn, "hash-mismatch");

            // Case E: Absurd section count
            Path badCount = dir.resolve("badcount.ombdb");
            writeGzip(badCount, out -> {
                out.writeUTF("OMBDB001");
                out.writeUTF(image.hash());
                out.writeUTF(image.name());
                out.writeInt(999_999_999);
            });
            expectLoadFailsUnchanged(badCount, target, fn, "absurd-count");

            // Case F: Valid symbol prefix followed by invalid comment containing NUL (proves staged rollback!)
            Path partialCorrupt = dir.resolve("partial_corrupt.ombdb");
            writeGzip(partialCorrupt, out -> {
                out.writeUTF("OMBDB001");
                out.writeUTF(image.hash());
                out.writeUTF(image.name());
                out.writeInt(1);
                out.writeLong(fn);
                out.writeUTF("should_never_commit");
                out.writeInt(1);
                out.writeLong(fn);
                out.writeUTF("bad\0comment");
            });
            expectLoadFailsUnchanged(partialCorrupt, target, fn, "mid-stream invalid comment");

            // Case G: Valid DB restores cleanly into fresh Analysis
            Analysis fresh = new Analysis(image);
            var loaded = ProjectDb.load(db, fresh);
            expect(loaded.symbols() == 1 && "atomic_export_fn".equals(fresh.symbols.name(fn))
                && "atomic comment".equals(fresh.book.comments.get(fn))
                && fresh.book.stars.contains(fn)
                && "blue".equals(fresh.book.blockColors.get(fn)), "Valid ProjectDb import failed");
        } finally {
            if (prevProp == null) System.clearProperty("omb.projects");
            else System.setProperty("omb.projects", prevProp);
            deleteTree(dir);
        }
    }

    @FunctionalInterface
    private interface StreamWriter { void write(DataOutputStream out) throws IOException; }

    private static void writeGzip(Path dest, StreamWriter w) throws IOException {
        try (var out = new DataOutputStream(new BufferedOutputStream(new GZIPOutputStream(Files.newOutputStream(dest))))) {
            w.write(out);
        }
    }

    private static void expectLoadFailsUnchanged(Path badDb, Analysis target, long fn, String label) {
        boolean threw = false;
        try {
            ProjectDb.load(badDb, target);
        } catch (IOException expected) {
            threw = true;
        }
        expect(threw, "Corrupt DB (" + label + ") was accepted instead of rejected");
        expect("sentinel_keep_me".equals(target.symbols.name(fn)), "Corrupt DB (" + label + ") mutated symbol state!");
        expect("sentinel_note".equals(target.book.comments.get(fn)), "Corrupt DB (" + label + ") mutated comment state!");
        expect(target.book.stars.contains(fn), "Corrupt DB (" + label + ") mutated bookmark state!");
    }

    private static void verifyBoundedAnalysisCache(Analysis data) {
        var fns = data.ordered.stream().filter(Image.Range::isFunction).toList();
        int probed = 0;
        for (var r : fns) {
            data.listing(r);
            data.flow(r);
            if (++probed >= Analysis.MAX_LISTING_CACHE + 25) break;
        }
        expect(data.listingCacheSize() <= Analysis.MAX_LISTING_CACHE,
            "Listing LRU cache exceeded bound: " + data.listingCacheSize());
        expect(data.flowCacheSize() <= Analysis.MAX_FLOW_CACHE,
            "Flow LRU cache exceeded bound: " + data.flowCacheSize());
        expect(data.count <= Analysis.MAX_XREFS, "Xref count exceeded MAX_XREFS bound: " + data.count);
    }

    private static void verifyNotesUndoRedo(Studio ui) {
        long rva = ui.current.range().start();
        ui.notes.reset();
        expect(!ui.notes.canUndo() && !ui.notes.canRedo(), "Notes undo/redo should start empty after reset");

        ui.notes.put(rva, "first note");
        ui.notes.put(rva, "second note");
        ui.notes.toggle(rva);
        expect("second note".equals(ui.data.book.comments.get(rva)) && ui.data.book.stars.contains(rva),
            "Notes put/toggle did not apply");
        expect(ui.notes.canUndo() && !ui.notes.canRedo(), "Undo button state wrong");

        expect(ui.notes.undo(), "Undo 1 (bookmark) failed");
        expect(!ui.data.book.stars.contains(rva) && "second note".equals(ui.data.book.comments.get(rva)),
            "Undo 1 did not revert bookmark only");

        expect(ui.notes.undo(), "Undo 2 (second note) failed");
        expect("first note".equals(ui.data.book.comments.get(rva)), "Undo 2 did not restore first note");

        expect(ui.notes.undo(), "Undo 3 (first note) failed");
        expect(!ui.data.book.comments.containsKey(rva), "Undo 3 did not remove first note");

        expect(ui.notes.redo(), "Redo 1 failed");
        expect("first note".equals(ui.data.book.comments.get(rva)), "Redo 1 did not reapply first note");

        expect(ui.notes.redo(), "Redo 2 failed");
        expect("second note".equals(ui.data.book.comments.get(rva)), "Redo 2 did not reapply second note");

        expect(ui.notes.redo(), "Redo 3 failed");
        expect(ui.data.book.stars.contains(rva), "Redo 3 did not reapply bookmark");

        // Clean up test notes via undo
        ui.notes.undo(); ui.notes.undo(); ui.notes.undo();
        ui.notes.reset();
    }

    private static void verifyPinnableXrefs(Studio ui, Path folder) {
        // Pick a function that has outgoing or incoming xrefs
        Image.Range withRefs = null;
        Image.Range otherFn = null;
        for (var r : ui.shown) {
            if (!r.isFunction()) continue;
            var out = ui.data.outgoing.getOrDefault(r.start(), List.of());
            var in = ui.data.incoming.getOrDefault(r.start(), List.of());
            if (withRefs == null && out.size() + in.size() >= 2) withRefs = r;
            else if (withRefs != null && r.start() != withRefs.start()) { otherFn = r; break; }
        }
        if (withRefs == null || otherFn == null) return;

        ui.navigate(withRefs, false);
        expect(ui.refs.shownTargetRva() == withRefs.start(), "Xrefs did not display current function");

        // Pin Xrefs and navigate away -> target must stay pinned!
        ui.refs.pin.doClick(0);
        expect(ui.refs.pin.isSelected(), "Xrefs pin toggle failed");
        ui.navigate(otherFn, false);
        expect(ui.refs.shownTargetRva() == withRefs.start(),
            "Pinned Xrefs changed target after navigation!");

        // Kind filter test: filter by a present kind
        var outRefs = ui.data.outgoing.getOrDefault(withRefs.start(), List.of());
        if (!outRefs.isEmpty()) {
            String kind = outRefs.getFirst().kind();
            ui.refs.kindFilter.setSelectedItem(kind);
            int rows = ui.refs.outgoing.getRowCount();
            expect(rows > 0, "XREF kind filter returned zero rows for existing kind: " + kind);
            for (int i = 0; i < rows; i++) {
                expect(kind.equals(ui.refs.outgoing.getValueAt(i, 0)),
                    "XREF kind filter leaked wrong kind: " + ui.refs.outgoing.getValueAt(i, 0));
            }
            // Text filter test
            String sampleDesc = String.valueOf(ui.refs.outgoing.getValueAt(0, 1));
            String token = sampleDesc.length() > 6 ? sampleDesc.substring(0, 6) : sampleDesc;
            ui.refs.filter.setText(token);
            expect(ui.refs.outgoing.getRowCount() >= 1, "XREF text search failed for token: " + token);
            DesktopTest.capture(ui, folder.resolve("104-xref-pinned-filter.png"));
            ui.refs.filter.setText("");
            ui.refs.kindFilter.setSelectedIndex(0);
        }

        // Unpinning must immediately snap back to current function (`otherFn`)
        ui.refs.pin.doClick(0);
        expect(!ui.refs.pin.isSelected() && ui.refs.shownTargetRva() == otherFn.start(),
            "Unpinning Xrefs did not sync back to current function");
    }

    private static void verifyNotesSaveErrorSurface(Image image) throws Exception {
        Path dir = Files.createTempDirectory("omb-nb-err-");
        String prevProp = System.getProperty("omb.projects");
        try {
            long firstFn = image.ranges().stream().filter(Image.Range::isFunction).findFirst().orElseThrow().start();
            Path nbFile = dir.resolve(image.hash() + ".properties");
            Files.writeString(nbFile, "version=99\nsha256=" + image.hash() + "\n", StandardCharsets.UTF_8);
            System.setProperty("omb.projects", dir.toString());
            Analysis blocked = new Analysis(image);
            var errUi = new Studio();
            try {
                errUi.frame.setSize(1200, 760);
                errUi.frame.setLocation(-5000, 0);
                errUi.frame.setVisible(true);
                errUi.install(blocked);
                errUi.notes.put(firstFn, "in-memory edit survives save error");
                expect("in-memory edit survives save error".equals(blocked.book.comments.get(firstFn)),
                    "In-memory note lost after save failure");
                expect(errUi.notes.lastSaveError() != null && !errUi.notes.saveError.getText().isBlank(),
                    "Notes save-error banner did not surface blocked save failure");
            } finally {
                errUi.frame.dispose();
            }
        } finally {
            if (prevProp == null) System.clearProperty("omb.projects");
            else System.setProperty("omb.projects", prevProp);
            deleteTree(dir);
        }
    }

    private static void deleteTree(Path dir) throws IOException {
        try (var walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        }
    }
}
