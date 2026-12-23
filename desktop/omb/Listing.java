package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import com.github.icedland.iced.x86.fmt.StringOutput;
import com.github.icedland.iced.x86.fmt.intel.IntelFormatter;
import java.util.*;

record Listing(Image.Range range, List<Line> rows, int invalid) {
    record Line(long rva, String bytes, String op, String args, int flow, long target, long relative, Instruction insn) {
        Line(long rva, String bytes, String op, String args, int flow, long target) {
            this(rva, bytes, op, args, flow, target, -1, null);
        }
        Line(long rva, String bytes, String op, String args, int flow, long target, long relative) {
            this(rva, bytes, op, args, flow, target, relative, null);
        }
        String asm() { return args.isEmpty() ? op : op + " " + args; }
        boolean call() { return flow == FlowControl.CALL || flow == FlowControl.INDIRECT_CALL; }
        boolean branch() {
            return flow == FlowControl.CONDITIONAL_BRANCH || flow == FlowControl.UNCONDITIONAL_BRANCH ||
                flow == FlowControl.INDIRECT_BRANCH;
        }
        String text() { return "%08X  %-32s  %s".formatted(rva, bytes, asm()); }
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

    static Listing decode(Image image, Image.Range range) {
        if (image.isa() == Image.Isa.ARM64) return Arm64Disasm.decode(image, range);
        if (range.size() > 2 * 1024 * 1024) throw new IllegalArgumentException(I18n.t("단일 범위 크기 제한: 2 MiB", "Single range size limit: 2 MiB"));

        var linear = decodeLinear(image, range);
        // Trigger CFG-guided recursive-descent disassembly when anti-disasm junk bytes, jmp -1 overlapping insns,
        // or obfuscated indirect jumps appear (applies to BOTH UNWIND SEH/CET functions and DISCOVERED functions!)
        if (range.isFunction() && needsRecursiveDescent(linear)) {
            var rec = decodeRecursive(image, range);
            if (!rec.rows().isEmpty() && rec.invalid() <= linear.invalid()) return rec;
        }
        return linear;
    }

    private static boolean needsRecursiveDescent(Listing linear) {
        if (linear.invalid() > 0) return true;
        var rows = linear.rows();
        for (int i = 0; i < rows.size(); i++) {
            var l = rows.get(i);
            // Overlapping `jmp -1` (`EB FF ...`) or any branch landing strictly inside an instruction!
            if (l.bytes().startsWith("eb ff") || l.bytes().equals("eb fe")) return true;
            if (l.target() != -1 && (l.branch() || l.call()) && l.insn() != null) {
                long len = l.insn().getLength();
                if (l.target() > l.rva() && l.target() < l.rva() + len) return true;
            }
            if (l.flow() == FlowControl.INDIRECT_BRANCH && (l.args().contains("[rsp-8]") || l.args().contains("[rsp-0x8]"))) {
                return true;
            }
            if (l.insn() != null && l.flow() == FlowControl.CONDITIONAL_BRANCH && i + 1 < rows.size()
                    && rows.get(i + 1).insn() != null
                    && IndirectResolver.isComplementaryJccPair(l.insn().getMnemonic(), l.target(),
                        rows.get(i + 1).insn().getMnemonic(), rows.get(i + 1).target())) {
                return true;
            }
            if (l.args().contains("gs:[0x30]") || l.args().contains("0x7ffe026c")) return true;
        }
        return false;
    }

    private static Listing decodeLinear(Image image, Image.Range range) {
        var source = new ByteArrayCodeReader(image.data(), range.offset(), range.size());
        var decoder = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), source, image.base() + range.start());
        var fmt = newFormatter();
        var text = new StringOutput();
        List<Line> rows = new ArrayList<>();
        int invalid = 0;
        for (int pos = 0; pos < range.size(); ) {
            var ins = decoder.decode();
            int length = ins.getLength();
            if (length < 1 || length > range.size() - pos) throw new IllegalStateException(I18n.t("디코더 경계 오류", "Decoder boundary error"));
            Line line = formatLine(image, range, pos, length, ins, fmt, text);
            if (ins.isInvalid()) invalid++;
            rows.add(line);
            pos += length;
        }
        return new Listing(range, List.copyOf(rows), invalid);
    }

    /**
     * CFG-guided recursive-descent disassembly for obfuscated/anti-disasm functions:
     * skips unreachable junk bytes (`0xE9`, `0x48 0xE8`, etc.) after opaque predicates, complementary `je/jne`,
     * and branchless indirect jumps (`push r; lea rsp,[rsp+8]; jmp [rsp-8]`), and attaches resolved indirect targets!
     */
    private static Listing decodeRecursive(Image image, Image.Range range) {
        var fmt = newFormatter();
        var text = new StringOutput();
        long start = range.start(), end = range.end();
        TreeMap<Long, Line> byRva = new TreeMap<>();
        ArrayDeque<Long> work = new ArrayDeque<>();
        Set<Long> visitedBlocks = new HashSet<>();
        work.add(start);
        visitedBlocks.add(start);
        int invalid = 0;
        int budget = 8192;

        while (!work.isEmpty() && budget > 0) {
            long pc = work.removeFirst();
            if (pc < start || pc >= end || byRva.containsKey(pc)) continue;
            int off = (int) (pc - start);
            var reader = new ByteArrayCodeReader(image.data(), range.offset() + off, range.size() - off);
            var dec = new com.github.icedland.iced.x86.dec.Decoder(image.bits(), reader, image.base() + pc);
            var resolver = new IndirectResolver(image.base());
            int prevJccMn = -1;
            long prevJccTarget = -1;

            while (pc < end && budget-- > 0) {
                if (byRva.containsKey(pc)) break;
                var ins = dec.decode();
                int len = ins.getLength();
                int pos = (int) (pc - start);
                if (len < 1 || pos + len > range.size()) break;
                Line line = formatLine(image, range, pos, len, ins, fmt, text);
                if (ins.isInvalid()) {
                    invalid++;
                    byRva.put(pc, line);
                    break;
                }
                int fc = ins.getFlowControl();
                long tgt = line.target();

                // Attach symbolically resolved indirect call/jump target onto the decoded Line!
                if (fc == FlowControl.INDIRECT_CALL) {
                    long resolved = resolver.resolveIndirectCall(ins);
                    if (resolved >= 0 && image.sectionAt(resolved) != null) {
                        line = new Line(line.rva(), line.bytes(), line.op(), line.args(), fc, resolved, line.relative(), ins);
                    }
                } else if (fc == FlowControl.INDIRECT_BRANCH || fc == FlowControl.RETURN) {
                    var br = resolver.resolveIndirectJump(ins);
                    if (br != null) {
                        long t1 = br.takenRva();
                        line = new Line(line.rva(), line.bytes(), line.op(), line.args(), fc, t1, line.relative(), ins);
                        byRva.put(pc, line);
                        if (t1 >= start && t1 < end && visitedBlocks.add(t1)) work.add(t1);
                        if (!br.unconditional() && br.fallRva() >= start && br.fallRva() < end && visitedBlocks.add(br.fallRva())) {
                            work.add(br.fallRva());
                        }
                        break;
                    }
                }

                byRva.put(pc, line);
                pc += len;

                if (fc == FlowControl.CONDITIONAL_BRANCH) {
                    var opDir = resolver.opaqueDirection(ins);
                    if (opDir == IndirectResolver.OpaqueDir.ALWAYS_TAKEN) {
                        if (tgt >= start && tgt < end && visitedBlocks.add(tgt)) work.add(tgt);
                        break; // Prune dead anti-disasm fallthrough!
                    } else if (opDir == IndirectResolver.OpaqueDir.NEVER_TAKEN) {
                        // Do not enqueue decoy taken target!
                    } else {
                        if (tgt >= start && tgt < end && visitedBlocks.add(tgt)) work.add(tgt);
                        if (IndirectResolver.isComplementaryJccPair(prevJccMn, prevJccTarget, ins.getMnemonic(), tgt)) {
                            break; // Prune anti-disasm junk after `je T; jne T`!
                        }
                    }
                    prevJccMn = ins.getMnemonic();
                    prevJccTarget = tgt;
                    resolver.step(ins);
                    continue;
                } else if (fc == FlowControl.UNCONDITIONAL_BRANCH) {
                    if (tgt >= start && tgt < end && visitedBlocks.add(tgt)) work.add(tgt);
                    break;
                } else if (fc == FlowControl.RETURN || fc == FlowControl.INDIRECT_BRANCH
                        || fc == FlowControl.EXCEPTION || fc == FlowControl.INTERRUPT) {
                    break;
                }
                prevJccMn = -1;
                prevJccTarget = -1;
                resolver.step(ins);
            }
        }
        return new Listing(range, List.copyOf(byRva.values()), invalid);
    }

    private static Line formatLine(Image image, Image.Range range, int pos, int length, Instruction ins,
                                   IntelFormatter fmt, StringOutput text) {
        String bytes = HexFormat.ofDelimiter(" ").formatHex(image.data(), range.offset() + pos, range.offset() + pos + length);
        if (ins.isInvalid()) {
            return new Line(range.start() + pos, bytes, ".byte", bytes, FlowControl.NEXT, -1, -1, null);
        }
        fmt.formatMnemonic(ins, text);
        String op = text.toStringAndReset();
        fmt.formatAllOperands(ins, text);
        String args = text.toStringAndReset();
        int op0 = ins.getOp0Kind();
        long target = (op0 == OpKind.NEAR_BRANCH64 || op0 == OpKind.NEAR_BRANCH32 || op0 == OpKind.NEAR_BRANCH16)
            ? ins.getNearBranchTarget() - image.base() : -1;
        long relative = -1;
        if (ins.isIPRelativeMemoryOperand()) {
            relative = ins.ipRelativeMemoryAddress() - image.base();
        } else if (image.bits() == 32 && ins.getOpCount() > 0) {
            for (int k = 0; k < ins.getOpCount(); k++) {
                if (ins.getOpKind(k) == OpKind.MEMORY && ins.getMemoryBase() == 0 && ins.getMemoryIndex() == 0) {
                    long disp = ins.getMemoryDisplacement64();
                    if (disp >= image.base()) { relative = disp - image.base(); break; }
                } else if (ins.getOpKind(k) == OpKind.IMMEDIATE32) {
                    long imm = Integer.toUnsignedLong(ins.getImmediate32());
                    if (imm >= image.base()) {
                        long cand = imm - image.base();
                        var sec = image.sectionAt(cand);
                        if (sec != null && !sec.executable()) { relative = cand; break; }
                    }
                }
            }
        }
        return new Line(range.start() + pos, bytes, op, args, ins.getFlowControl(), target, relative, ins);
    }
}
