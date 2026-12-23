package omb;

import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.Mnemonic;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.Register;
import java.util.*;

/**
 * General per-block symbolic resolver for obfuscated x86-64 control-flow and calls:
 *  - Split-offset RIP address chains (`lea r, [rip+d1]; lea r, [r+d2]; add r, d3`)
 *  - Branchless masked indirect JCC (`cmovcc r1, r2; push r1; lea rsp,[rsp+8]; jmp [rsp-8]` / `push r; ret` / `xchg [rsp], r; ret` / `jmp r`)
 *  - Indirect split-offset calls (`call reg`)
 *  - Windows x64 architectural opaque predicates (TEB->Self == gs:[0x30], TEB->PEB == gs:[0x60],
 *    KUSER_SHARED_DATA.NtMajorVersion < 0x100, PEB->ImageBaseAddress page-aligned)
 */
final class IndirectResolver {
    enum OpaqueDir { UNKNOWN, ALWAYS_TAKEN, NEVER_TAKEN }
    record BranchResolution(long takenRva, long fallRva, String condOp, boolean unconditional) {}
    private record CmovPair(long baseRva, long altRva, String condOp) {}

    private final long imageBase;
    private final Map<String, Long> regRva = new HashMap<>();
    private final Map<String, Long> regConst = new HashMap<>();
    private final Map<String, CmovPair> cmovPairs = new HashMap<>();
    private final Map<String, String> archTag = new HashMap<>(); // reg -> "TEB" | "PEB" | "KSD_NTVER_PTR" | "KSD_NTVER" | "PEB_BASE"
    private String lastPushedReg;
    private int pushedAge = 99;
    private int knownZf = -1; // -1 unknown, 1 proven ZF==1 (zero), 0 proven ZF==0 (non-zero)

    IndirectResolver(long imageBase) {
        this.imageBase = imageBase;
    }

    void reset() {
        regRva.clear();
        regConst.clear();
        cmovPairs.clear();
        archTag.clear();
        lastPushedReg = null;
        pushedAge = 99;
        knownZf = -1;
    }

    /** Check whether a conditional branch instruction is a proven Windows architectural opaque predicate. */
    OpaqueDir opaqueDirection(Instruction ins) {
        if (ins.getFlowControl() != FlowControl.CONDITIONAL_BRANCH || knownZf < 0) return OpaqueDir.UNKNOWN;
        int m = ins.getMnemonic();
        if (m == Mnemonic.JE) return knownZf == 1 ? OpaqueDir.ALWAYS_TAKEN : OpaqueDir.NEVER_TAKEN;
        if (m == Mnemonic.JNE) return knownZf == 1 ? OpaqueDir.NEVER_TAKEN : OpaqueDir.ALWAYS_TAKEN;
        return OpaqueDir.UNKNOWN;
    }

    /** Resolve an indirect `call reg` target RVA if `reg` holds a folded RIP-relative address, else -1. */
    long resolveIndirectCall(Instruction ins) {
        if (ins.getFlowControl() != FlowControl.INDIRECT_CALL) return -1;
        if (ins.getOpCount() == 1 && ins.getOp0Kind() == OpKind.REGISTER) {
            String r = FunctionSsa.canonicalReg(ins.getOp0Register());
            Long rva = regRva.get(r);
            return rva != null ? rva : -1;
        }
        return -1;
    }

    /** Resolve obfuscated indirect jump (`jmp reg`, `push r; lea rsp,[rsp+8]; jmp [rsp-8]`, `push r; ret`, `xchg [rsp],r; ret`). */
    BranchResolution resolveIndirectJump(Instruction ins) {
        int fc = ins.getFlowControl();
        String targetReg = null;
        if (fc == FlowControl.INDIRECT_BRANCH && ins.getOpCount() == 1) {
            if (ins.getOp0Kind() == OpKind.REGISTER) {
                targetReg = FunctionSsa.canonicalReg(ins.getOp0Register());
            } else if (ins.getOp0Kind() == OpKind.MEMORY
                    && ins.getMemoryBase() == Register.RSP && ins.getMemoryIndex() == Register.NONE
                    && ins.getMemoryDisplacement64() == -8L && lastPushedReg != null && pushedAge <= 2) {
                targetReg = lastPushedReg;
            }
        } else if (fc == FlowControl.RETURN && lastPushedReg != null && pushedAge <= 2) {
            targetReg = lastPushedReg;
        }
        if (targetReg == null) return null;

        CmovPair cp = cmovPairs.get(targetReg);
        if (cp != null) {
            return new BranchResolution(cp.altRva, cp.baseRva, cp.condOp, false);
        }
        Long rva = regRva.get(targetReg);
        if (rva != null) {
            return new BranchResolution(rva, -1, null, true);
        }
        return null;
    }

    /** Advance per-block symbolic state by one decoded instruction. */
    void step(Instruction ins) {
        int m = ins.getMnemonic();
        pushedAge++;

        // Track `push reg` and `xchg [rsp], reg` for `push reg; add/lea rsp, 8; jmp [rsp-8]` & `xchg [rsp], reg; ret`
        if (m == Mnemonic.PUSH && ins.getOpCount() == 1 && ins.getOp0Kind() == OpKind.REGISTER) {
            lastPushedReg = FunctionSsa.canonicalReg(ins.getOp0Register());
            pushedAge = 0;
            return;
        }
        if (m == Mnemonic.XCHG && ins.getOpCount() == 2) {
            if (ins.getOp0Kind() == OpKind.MEMORY && ins.getMemoryBase() == Register.RSP
                    && ins.getMemoryDisplacement64() == 0 && ins.getOp1Kind() == OpKind.REGISTER) {
                lastPushedReg = FunctionSsa.canonicalReg(ins.getOp1Register());
                pushedAge = 0;
                return;
            }
            if (ins.getOp1Kind() == OpKind.MEMORY && ins.getMemoryBase() == Register.RSP
                    && ins.getMemoryDisplacement64() == 0 && ins.getOp0Kind() == OpKind.REGISTER) {
                lastPushedReg = FunctionSsa.canonicalReg(ins.getOp0Register());
                pushedAge = 0;
                return;
            }
        }
        if ((m == Mnemonic.LEA || m == Mnemonic.ADD) && ins.getOpCount() >= 2
                && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp0Register() == Register.RSP) {
            // `lea rsp, [rsp+8]` or `add rsp, 8` right before `jmp qword ptr [rsp-8]` preserves lastPushedReg!
            return;
        }

        // LEA does not modify RFLAGS
        if (m == Mnemonic.LEA && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            archTag.remove(dst);
            cmovPairs.remove(dst);
            regConst.remove(dst);
            if (ins.isIPRelativeMemoryOperand()) {
                regRva.put(dst, ins.ipRelativeMemoryAddress() - imageBase);
            } else if (ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
                String base = FunctionSsa.canonicalReg(ins.getMemoryBase());
                Long bv = regRva.get(base);
                if (bv != null) regRva.put(dst, bv + ins.getMemoryDisplacement64());
                else regRva.remove(dst);
            } else {
                regRva.remove(dst);
            }
            return;
        }

        // MOV does not modify RFLAGS
        if ((m == Mnemonic.MOV || m == Mnemonic.MOVZX || m == Mnemonic.MOVSX || m == Mnemonic.MOVSXD)
                && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            cmovPairs.remove(dst);
            int k1 = ins.getOp1Kind();
            if (k1 == OpKind.REGISTER) {
                String src = FunctionSsa.canonicalReg(ins.getOp1Register());
                copyState(dst, src);
            } else if (k1 >= OpKind.IMMEDIATE8 && k1 <= OpKind.IMMEDIATE64) {
                long imm = ins.getImmediate(1);
                regRva.remove(dst);
                regConst.put(dst, imm);
                if (imm == 0x7FFE026CL) archTag.put(dst, "KSD_NTVER_PTR");
                else archTag.remove(dst);
            } else if (k1 == OpKind.MEMORY) {
                regRva.remove(dst);
                regConst.remove(dst);
                if (ins.getSegmentPrefix() == Register.GS && ins.getMemoryBase() == Register.NONE
                        && ins.getMemoryIndex() == Register.NONE) {
                    long disp = ins.getMemoryDisplacement64();
                    if (disp == 0x30L) archTag.put(dst, "TEB");
                    else if (disp == 0x60L) archTag.put(dst, "PEB");
                    else archTag.remove(dst);
                } else if (ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
                    String base = FunctionSsa.canonicalReg(ins.getMemoryBase());
                    long disp = ins.getMemoryDisplacement64();
                    String tag = archTag.get(base);
                    if ("KSD_NTVER_PTR".equals(tag) && disp == 0) archTag.put(dst, "KSD_NTVER");
                    else if ("PEB".equals(tag) && disp == 0x10L) archTag.put(dst, "PEB_BASE");
                    else archTag.remove(dst);
                } else {
                    archTag.remove(dst);
                }
            }
            return;
        }

        // CMOVcc: branchless conditional target selection!
        String cmovCond = cmovToJcc(m);
        if (cmovCond != null && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER && ins.getOp1Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            String src = FunctionSsa.canonicalReg(ins.getOp1Register());
            Long baseRva = regRva.get(dst);
            Long altRva = regRva.get(src);
            if (baseRva != null && altRva != null) {
                // If RFLAGS is already proven opaque, resolve deterministically!
                if (knownZf == 1 && cmovCond.equals("jne")) {
                    cmovPairs.remove(dst); // never taken -> stays baseRva!
                } else if (knownZf == 1 && cmovCond.equals("je")) {
                    regRva.put(dst, altRva);
                    cmovPairs.remove(dst); // always taken -> becomes altRva!
                } else {
                    cmovPairs.put(dst, new CmovPair(baseRva, altRva, cmovCond));
                }
            } else {
                regRva.remove(dst);
                cmovPairs.remove(dst);
            }
            archTag.remove(dst);
            return;
        }

        // Check architectural opaque predicates on XOR / TEST / CMP
        if (m == Mnemonic.XOR && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            if (ins.getOp1Kind() == OpKind.MEMORY && ins.getMemoryBase() != Register.NONE && ins.getMemoryIndex() == Register.NONE) {
                String base = FunctionSsa.canonicalReg(ins.getMemoryBase());
                long disp = ins.getMemoryDisplacement64();
                String dTag = archTag.get(dst);
                String bTag = archTag.get(base);
                if ("TEB".equals(dTag) && "TEB".equals(bTag) && disp == 0x30L) {
                    knownZf = 1; // TEB ^ TEB->Self == 0 ALWAYS on Windows x64!
                    regRva.remove(dst); archTag.remove(dst); cmovPairs.remove(dst);
                    return;
                }
                if ("PEB".equals(dTag) && "TEB".equals(bTag) && disp == 0x60L) {
                    knownZf = 1; // PEB ^ TEB->PEB == 0 ALWAYS on Windows x64!
                    regRva.remove(dst); archTag.remove(dst); cmovPairs.remove(dst);
                    return;
                }
            } else if (ins.getOp1Kind() == OpKind.REGISTER && dst.equals(FunctionSsa.canonicalReg(ins.getOp1Register()))) {
                knownZf = 1;
                regRva.remove(dst); regConst.put(dst, 0L); archTag.remove(dst); cmovPairs.remove(dst);
                return;
            }
        }
        if (m == Mnemonic.TEST && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            int k1 = ins.getOp1Kind();
            if (k1 >= OpKind.IMMEDIATE8 && k1 <= OpKind.IMMEDIATE64) {
                long imm = ins.getImmediate(1) & 0xffffffffL;
                String tag = archTag.get(dst);
                if ("KSD_NTVER".equals(tag) && imm == 0xffffff00L) {
                    knownZf = 1; // KUSER_SHARED_DATA.NtMajorVersion (10) & 0xffffff00 == 0 ALWAYS!
                    return;
                }
                if ("PEB_BASE".equals(tag) && (imm == 0xfffL || imm == 0xffffL)) {
                    knownZf = 1; // PEB->ImageBaseAddress is 64KB aligned ALWAYS!
                    return;
                }
            }
        }

        // ADD/SUB on tracked RVA register (e.g. split-offset arithmetic)
        if ((m == Mnemonic.ADD || m == Mnemonic.SUB) && ins.getOpCount() == 2 && ins.getOp0Kind() == OpKind.REGISTER) {
            String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
            int k1 = ins.getOp1Kind();
            if (k1 >= OpKind.IMMEDIATE8 && k1 <= OpKind.IMMEDIATE64 && regRva.containsKey(dst)) {
                long imm = ins.getImmediate(1);
                regRva.put(dst, m == Mnemonic.ADD ? regRva.get(dst) + imm : regRva.get(dst) - imm);
            } else {
                regRva.remove(dst);
            }
            cmovPairs.remove(dst);
            archTag.remove(dst);
            knownZf = -1;
            return;
        }

        // Any other flag-modifying or register-writing instruction clears unknown state conservatively
        if (ins.getFlowControl() == FlowControl.CALL || ins.getFlowControl() == FlowControl.INDIRECT_CALL) {
            for (String vol : new String[]{"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}) {
                regRva.remove(vol); regConst.remove(vol); cmovPairs.remove(vol); archTag.remove(vol);
            }
            knownZf = -1;
            return;
        }
        if (m != Mnemonic.NOP && m != Mnemonic.JMP && m != Mnemonic.PUSH && m != Mnemonic.POP
                && m != Mnemonic.PUSHFQ && m != Mnemonic.POPFQ
                && ins.getFlowControl() != FlowControl.CONDITIONAL_BRANCH) {
            if (ins.getOpCount() > 0 && ins.getOp0Kind() == OpKind.REGISTER) {
                String dst = FunctionSsa.canonicalReg(ins.getOp0Register());
                regRva.remove(dst); regConst.remove(dst); cmovPairs.remove(dst); archTag.remove(dst);
            }
            knownZf = -1;
        }
    }

    private void copyState(String dst, String src) {
        if (regRva.containsKey(src)) regRva.put(dst, regRva.get(src)); else regRva.remove(dst);
        if (regConst.containsKey(src)) regConst.put(dst, regConst.get(src)); else regConst.remove(dst);
        if (archTag.containsKey(src)) archTag.put(dst, archTag.get(src)); else archTag.remove(dst);
    }

    private static String cmovToJcc(int m) {
        return switch (m) {
            case Mnemonic.CMOVE -> "je";
            case Mnemonic.CMOVNE -> "jne";
            case Mnemonic.CMOVB -> "jb";
            case Mnemonic.CMOVAE -> "jae";
            case Mnemonic.CMOVBE -> "jbe";
            case Mnemonic.CMOVA -> "ja";
            case Mnemonic.CMOVL -> "jl";
            case Mnemonic.CMOVGE -> "jge";
            case Mnemonic.CMOVLE -> "jle";
            case Mnemonic.CMOVG -> "jg";
            case Mnemonic.CMOVS -> "js";
            case Mnemonic.CMOVNS -> "jns";
            default -> null;
        };
    }

    /** Check if two consecutive conditional jumps form an unconditional `jcc T; j!cc T` anti-disasm pair. */
    static boolean isComplementaryJccPair(int m1, long t1, int m2, long t2) {
        if (t1 < 0 || t1 != t2) return false;
        return (m1 == Mnemonic.JE && m2 == Mnemonic.JNE) || (m1 == Mnemonic.JNE && m2 == Mnemonic.JE)
            || (m1 == Mnemonic.JB && m2 == Mnemonic.JAE) || (m1 == Mnemonic.JAE && m2 == Mnemonic.JB)
            || (m1 == Mnemonic.JA && m2 == Mnemonic.JBE) || (m1 == Mnemonic.JBE && m2 == Mnemonic.JA)
            || (m1 == Mnemonic.JL && m2 == Mnemonic.JGE) || (m1 == Mnemonic.JGE && m2 == Mnemonic.JL)
            || (m1 == Mnemonic.JG && m2 == Mnemonic.JLE) || (m1 == Mnemonic.JLE && m2 == Mnemonic.JG)
            || (m1 == Mnemonic.JS && m2 == Mnemonic.JNS) || (m1 == Mnemonic.JNS && m2 == Mnemonic.JS);
    }
}
