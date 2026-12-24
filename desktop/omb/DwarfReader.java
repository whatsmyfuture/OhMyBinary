package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Pure-Java ELF DWARF (v2–v5, 32-bit & 64-bit) debug information reader.
 * Parses `.debug_info`, `.debug_abbrev`, `.debug_str`, `.debug_line_str`, `.debug_str_offsets`, and `.debug_addr`
 * to recover function names (demangled), C prototypes, local stack variables (`DW_OP_fbreg`), structs, unions, and enums.
 */
final class DwarfReader {
    record DwarfData(
        Map<Long, String> functions,
        Map<Long, Map<String, String>> funcLocals,
        Map<Long, String> funcSignatures,
        List<String> structDefs,
        List<String> enumDefs,
        int cuCount
    ) {}

    static final DwarfData EMPTY = new DwarfData(Map.of(), Map.of(), Map.of(), List.of(), List.of(), 0);

    // Safety limits against huge or corrupted DWARF sections
    private static final int MAX_DEBUG_INFO_BYTES = 64 * 1024 * 1024;
    private static final int MAX_CUS = 256;
    private static final int MAX_DIES = 200_000;
    private static final int MAX_DEPTH = 64;
    private static final int MAX_TYPES_OUT = 1024;

    // DWARF tags
    private static final int DW_TAG_array_type = 0x01;
    private static final int DW_TAG_class_type = 0x02;
    private static final int DW_TAG_enumeration_type = 0x04;
    private static final int DW_TAG_formal_parameter = 0x05;
    private static final int DW_TAG_member = 0x0D;
    private static final int DW_TAG_pointer_type = 0x0F;
    private static final int DW_TAG_reference_type = 0x10;
    private static final int DW_TAG_compile_unit = 0x11;
    private static final int DW_TAG_structure_type = 0x13;
    private static final int DW_TAG_subroutine_type = 0x15;
    private static final int DW_TAG_typedef = 0x16;
    private static final int DW_TAG_union_type = 0x17;
    private static final int DW_TAG_subrange_type = 0x21;
    private static final int DW_TAG_base_type = 0x24;
    private static final int DW_TAG_const_type = 0x26;
    private static final int DW_TAG_enumerator = 0x28;
    private static final int DW_TAG_subprogram = 0x2E;
    private static final int DW_TAG_variable = 0x34;
    private static final int DW_TAG_volatile_type = 0x35;
    private static final int DW_TAG_restrict_type = 0x37;
    private static final int DW_TAG_rvalue_reference_type = 0x42;

    // DWARF attributes
    private static final int DW_AT_location = 0x02;
    private static final int DW_AT_name = 0x03;
    private static final int DW_AT_byte_size = 0x0B;
    private static final int DW_AT_low_pc = 0x11;
    private static final int DW_AT_const_value = 0x1C;
    private static final int DW_AT_upper_bound = 0x2F;
    private static final int DW_AT_abstract_origin = 0x31;
    private static final int DW_AT_artificial = 0x34;
    private static final int DW_AT_count = 0x37;
    private static final int DW_AT_data_member_location = 0x38;
    private static final int DW_AT_declaration = 0x3C;
    private static final int DW_AT_encoding = 0x3E;
    private static final int DW_AT_frame_base = 0x40;
    private static final int DW_AT_specification = 0x47;
    private static final int DW_AT_type = 0x49;
    private static final int DW_AT_linkage_name = 0x6E;
    private static final int DW_AT_str_offsets_base = 0x72;
    private static final int DW_AT_addr_base = 0x73;
    private static final int DW_AT_MIPS_linkage_name = 0x2007;

    // DWARF forms
    private static final int DW_FORM_addr = 0x01;
    private static final int DW_FORM_block2 = 0x03;
    private static final int DW_FORM_block4 = 0x04;
    private static final int DW_FORM_data2 = 0x05;
    private static final int DW_FORM_data4 = 0x06;
    private static final int DW_FORM_data8 = 0x07;
    private static final int DW_FORM_string = 0x08;
    private static final int DW_FORM_block = 0x09;
    private static final int DW_FORM_block1 = 0x0A;
    private static final int DW_FORM_data1 = 0x0B;
    private static final int DW_FORM_flag = 0x0C;
    private static final int DW_FORM_sdata = 0x0D;
    private static final int DW_FORM_strp = 0x0E;
    private static final int DW_FORM_udata = 0x0F;
    private static final int DW_FORM_ref_addr = 0x10;
    private static final int DW_FORM_ref1 = 0x11;
    private static final int DW_FORM_ref2 = 0x12;
    private static final int DW_FORM_ref4 = 0x13;
    private static final int DW_FORM_ref8 = 0x14;
    private static final int DW_FORM_ref_udata = 0x15;
    private static final int DW_FORM_indirect = 0x16;
    private static final int DW_FORM_sec_offset = 0x17;
    private static final int DW_FORM_exprloc = 0x18;
    private static final int DW_FORM_flag_present = 0x19;
    private static final int DW_FORM_strx = 0x1A;
    private static final int DW_FORM_addrx = 0x1B;
    private static final int DW_FORM_ref_sup4 = 0x1C;
    private static final int DW_FORM_strp_sup = 0x1D;
    private static final int DW_FORM_data16 = 0x1E;
    private static final int DW_FORM_line_strp = 0x1F;
    private static final int DW_FORM_ref_sig8 = 0x20;
    private static final int DW_FORM_implicit_const = 0x21;
    private static final int DW_FORM_loclistx = 0x22;
    private static final int DW_FORM_rnglistx = 0x23;
    private static final int DW_FORM_ref_sup8 = 0x24;
    private static final int DW_FORM_strx1 = 0x25;
    private static final int DW_FORM_strx2 = 0x26;
    private static final int DW_FORM_strx3 = 0x27;
    private static final int DW_FORM_strx4 = 0x28;
    private static final int DW_FORM_addrx1 = 0x29;
    private static final int DW_FORM_addrx2 = 0x2A;
    private static final int DW_FORM_addrx3 = 0x2B;
    private static final int DW_FORM_addrx4 = 0x2C;

    // DWARF v5 unit types
    private static final int DW_UT_type = 0x02;
    private static final int DW_UT_skeleton = 0x04;
    private static final int DW_UT_split_compile = 0x05;
    private static final int DW_UT_split_type = 0x06;

    // DWARF base type encodings
    private static final int DW_ATE_address = 0x01;
    private static final int DW_ATE_boolean = 0x02;
    private static final int DW_ATE_float = 0x04;
    private static final int DW_ATE_signed = 0x05;
    private static final int DW_ATE_signed_char = 0x06;
    private static final int DW_ATE_unsigned = 0x07;
    private static final int DW_ATE_unsigned_char = 0x08;

    // DWARF expression opcodes
    private static final int DW_OP_plus_uconst = 0x23;
    private static final int DW_OP_breg4 = 0x74;
    private static final int DW_OP_breg5 = 0x75;
    private static final int DW_OP_breg6 = 0x76;
    private static final int DW_OP_breg7 = 0x77;
    private static final int DW_OP_breg29 = 0x8D;
    private static final int DW_OP_breg31 = 0x8F;
    private static final int DW_OP_fbreg = 0x91;
    private static final int DW_OP_call_frame_cfa = 0x9C;

    private DwarfReader() {}

    static DwarfData parse(Image image) {
        if (image == null || image.data() == null || image.data().length < 16) {
            return EMPTY;
        }
        try {
            Map<String, Slice> secs = locateDebugSections(image);
            Slice debugInfo = secs.get(".debug_info");
            Slice debugAbbrev = secs.get(".debug_abbrev");
            if (debugInfo == null || debugAbbrev == null || debugInfo.len <= 0 || debugAbbrev.len <= 0) {
                return EMPTY;
            }
            if (debugInfo.len > MAX_DEBUG_INFO_BYTES) return EMPTY;

            return new Parser(image, debugInfo, debugAbbrev,
                secs.get(".debug_str"), secs.get(".debug_line_str"),
                secs.get(".debug_str_offsets"), secs.get(".debug_addr")).run();
        } catch (RuntimeException ignored) {
            return EMPTY;
        }
    }

    private record Slice(byte[] buf, int off, int len) {
        int end() { return off + len; }
    }

    /**
     * Locate `.debug_*` sections by parsing the ELF32/ELF64 section header table directly from `image.data()`
     * (since ELF DWARF sections have `SHF_ALLOC == 0` and are omitted from `image.sections()`), then fall back
     * to `image.sections()` for PE/Mach-O DWARF or synthetic images.
     */
    private static Map<String, Slice> locateDebugSections(Image image) {
        byte[] data = image.data();
        Map<String, Slice> out = new HashMap<>();
        Set<String> wanted = Set.of(
            ".debug_info", ".debug_abbrev", ".debug_str", ".debug_line_str", ".debug_str_offsets", ".debug_addr"
        );
        // 1. Direct ELF32/ELF64 section header table scan (handles non-SHF_ALLOC debug sections)
        if (data.length >= 52 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' && data[5] == 1) {
            var bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            int eiClass = data[4] & 0xFF;
            if (eiClass == 2 && data.length >= 64) {
                long shoff = bb.getLong(40);
                int shentsize = Short.toUnsignedInt(bb.getShort(58));
                int shnum = Short.toUnsignedInt(bb.getShort(60));
                int shstrndx = Short.toUnsignedInt(bb.getShort(62));
                if (shoff > 0 && shnum > 0 && shentsize >= 64 && shoff + (long) shnum * shentsize <= data.length && shstrndx < shnum) {
                    int sp = (int) (shoff + (long) shstrndx * shentsize);
                    long shstrOff = bb.getLong(sp + 24);
                    long shstrSz = bb.getLong(sp + 32);
                    if (shstrOff >= 0 && shstrSz > 0 && shstrOff + shstrSz <= data.length) {
                        int shstrEnd = (int) (shstrOff + shstrSz);
                        for (int i = 0; i < shnum; i++) {
                            int p = (int) (shoff + (long) i * shentsize);
                            int nameOff = bb.getInt(p);
                            int type = bb.getInt(p + 4);
                            long flags = bb.getLong(p + 8);
                            long off = bb.getLong(p + 24);
                            long size = bb.getLong(p + 32);
                            if (type == 8 || (flags & 0x800L) != 0 || size <= 0) continue; // skip NOBITS & SHF_COMPRESSED
                            if (off < 0 || off + size > data.length || size > Integer.MAX_VALUE) continue;
                            String nm = readCString(data, (int) shstrOff + nameOff, shstrEnd);
                            if (wanted.contains(nm)) {
                                out.putIfAbsent(nm, new Slice(data, (int) off, (int) size));
                            }
                        }
                    }
                }
            } else if (eiClass == 1) {
                long shoff = Integer.toUnsignedLong(bb.getInt(32));
                int shentsize = Short.toUnsignedInt(bb.getShort(46));
                int shnum = Short.toUnsignedInt(bb.getShort(48));
                int shstrndx = Short.toUnsignedInt(bb.getShort(50));
                if (shoff > 0 && shnum > 0 && shentsize >= 40 && shoff + (long) shnum * shentsize <= data.length && shstrndx < shnum) {
                    int sp = (int) (shoff + (long) shstrndx * shentsize);
                    long shstrOff = Integer.toUnsignedLong(bb.getInt(sp + 16));
                    long shstrSz = Integer.toUnsignedLong(bb.getInt(sp + 20));
                    if (shstrOff >= 0 && shstrSz > 0 && shstrOff + shstrSz <= data.length) {
                        int shstrEnd = (int) (shstrOff + shstrSz);
                        for (int i = 0; i < shnum; i++) {
                            int p = (int) (shoff + (long) i * shentsize);
                            int nameOff = bb.getInt(p);
                            int type = bb.getInt(p + 4);
                            long flags = Integer.toUnsignedLong(bb.getInt(p + 8));
                            long off = Integer.toUnsignedLong(bb.getInt(p + 16));
                            long size = Integer.toUnsignedLong(bb.getInt(p + 20));
                            if (type == 8 || (flags & 0x800L) != 0 || size <= 0) continue;
                            if (off < 0 || off + size > data.length || size > Integer.MAX_VALUE) continue;
                            String nm = readCString(data, (int) shstrOff + nameOff, shstrEnd);
                            if (wanted.contains(nm)) {
                                out.putIfAbsent(nm, new Slice(data, (int) off, (int) size));
                            }
                        }
                    }
                }
            }
        }
        // 2. Fallback to image.sections() (for PE MinGW / Mach-O DWARF or synthetic test images)
        if (image.sections() != null) {
            for (var s : image.sections()) {
                if (wanted.contains(s.name()) && s.rawOffset() >= 0 && s.rawSize() > 0
                        && s.rawOffset() + s.rawSize() <= data.length) {
                    out.putIfAbsent(s.name(), new Slice(data, s.rawOffset(), s.rawSize()));
                }
            }
        }
        return out;
    }

    private record AttrSpec(int name, int form, long implicitConst) {}
    private record AbbrevDecl(int code, int tag, boolean hasChildren, List<AttrSpec> attrs) {}

    private static final class TypeDie {
        final int tag;
        String name;
        long typeRef = -1;
        long byteSize = -1;
        int encoding = -1;
        boolean declaration;
        long arrayCount = -1; // populated from child DW_TAG_subrange_type
        List<MemberDie> members;
        List<EnumItem> enumerators;

        TypeDie(int tag) { this.tag = tag; }
    }

    private record MemberDie(String name, long typeRef, long offset) {}
    private record EnumItem(String name, long value) {}

    private static final class VarDie {
        final boolean isParam;
        String name;
        long typeRef = -1;
        boolean artificial;
        boolean hasSlot;
        long fbregOffset;
        boolean usesFbreg;
        VarDie(boolean isParam) { this.isParam = isParam; }
    }

    private static final class SubprogramDie {
        final long dieOffset;
        String name;
        String linkageName;
        long lowPc = -1;
        boolean hasLowPc;
        long retTypeRef = -1;
        long specRef = -1;
        boolean declaration;
        boolean frameBaseIsCfa;
        final List<VarDie> params = new ArrayList<>();
        final List<VarDie> vars = new ArrayList<>();

        SubprogramDie(long dieOffset) { this.dieOffset = dieOffset; }
    }

    private static final class ScopeEntry {
        final int tag;
        final Object ctx; // SubprogramDie, TypeDie, or null
        ScopeEntry(int tag, Object ctx) { this.tag = tag; this.ctx = ctx; }
    }

    private static final class Parser {
        final Image image;
        final Slice info;
        final Slice abbrev;
        final Slice str;
        final Slice lineStr;
        final Slice strOffsets;
        final Slice addrSec;
        final ByteBuffer infoBb;
        final ByteBuffer abbrevBb;
        final Map<Long, Map<Integer, AbbrevDecl>> abbrevCache = new HashMap<>();

        final Map<Long, TypeDie> types = new HashMap<>();
        final Map<Long, SubprogramDie> subprogramsByOff = new LinkedHashMap<>();
        final List<TypeDie> structList = new ArrayList<>();
        final List<TypeDie> enumList = new ArrayList<>();
        int cuCount;
        int totalDies;

        Parser(Image image, Slice info, Slice abbrev, Slice str, Slice lineStr, Slice strOffsets, Slice addrSec) {
            this.image = image;
            this.info = info;
            this.abbrev = abbrev;
            this.str = str;
            this.lineStr = lineStr;
            this.strOffsets = strOffsets;
            this.addrSec = addrSec;
            this.infoBb = ByteBuffer.wrap(info.buf).order(ByteOrder.LITTLE_ENDIAN);
            this.abbrevBb = ByteBuffer.wrap(abbrev.buf).order(ByteOrder.LITTLE_ENDIAN);
        }

        DwarfData run() {
            int pos = info.off;
            int infoEnd = info.end();

            while (pos + 4 <= infoEnd && cuCount < MAX_CUS && totalDies < MAX_DIES) {
                int cuStart = pos;
                long unitLen = Integer.toUnsignedLong(infoBb.getInt(pos));
                pos += 4;
                if (unitLen == 0) break;
                boolean is64 = false;
                if (unitLen == 0xFFFFFFFFL) {
                    if (pos + 8 > infoEnd) break;
                    is64 = true;
                    unitLen = infoBb.getLong(pos);
                    pos += 8;
                } else if (unitLen >= 0xFFFFFF00L) {
                    break;
                }
                if (unitLen < 7 || pos + unitLen > infoEnd) break;
                int cuEnd = (int) (pos + unitLen);
                int offsetSize = is64 ? 8 : 4;

                if (pos + 2 > cuEnd) break;
                int version = Short.toUnsignedInt(infoBb.getShort(pos));
                pos += 2;
                if (version < 2 || version > 5) {
                    pos = cuEnd;
                    continue;
                }

                long abbrevOff;
                int addrSize;
                if (version == 5) {
                    if (pos + 2 + offsetSize > cuEnd) { pos = cuEnd; continue; }
                    int unitType = info.buf[pos++] & 0xFF;
                    addrSize = info.buf[pos++] & 0xFF;
                    abbrevOff = readOffset(infoBb, pos, offsetSize);
                    pos += offsetSize;
                    if (unitType == DW_UT_skeleton || unitType == DW_UT_split_compile) {
                        pos += 8; // dwo_id
                    } else if (unitType == DW_UT_type || unitType == DW_UT_split_type) {
                        pos += 8 + offsetSize; // type_signature + type_offset
                    }
                } else {
                    if (pos + offsetSize + 1 > cuEnd) { pos = cuEnd; continue; }
                    abbrevOff = readOffset(infoBb, pos, offsetSize);
                    pos += offsetSize;
                    addrSize = info.buf[pos++] & 0xFF;
                }

                if (pos > cuEnd || (addrSize != 4 && addrSize != 8)) {
                    pos = cuEnd;
                    continue;
                }

                Map<Integer, AbbrevDecl> abbrevTable = loadAbbrevTable(abbrevOff);
                if (abbrevTable == null || abbrevTable.isEmpty()) {
                    pos = cuEnd;
                    continue;
                }
                cuCount++;
                parseCuDies(cuStart - info.off, pos, cuEnd, version, is64, offsetSize, addrSize, abbrevTable);
                pos = cuEnd;
            }

            return buildOutput();
        }

        private Map<Integer, AbbrevDecl> loadAbbrevTable(long abbrevOffset) {
            if (abbrevOffset < 0 || abbrevOffset >= abbrev.len) return null;
            return abbrevCache.computeIfAbsent(abbrevOffset, off -> {
                Map<Integer, AbbrevDecl> map = new HashMap<>();
                int[] p = { abbrev.off + off.intValue() };
                int end = abbrev.end();
                int guard = 0;
                while (p[0] < end && guard++ < 65_536) {
                    int code = (int) readUleb128(abbrev.buf, p, end);
                    if (code == 0) break;
                    int tag = (int) readUleb128(abbrev.buf, p, end);
                    if (p[0] >= end) break;
                    boolean hasChildren = (abbrev.buf[p[0]++] & 0xFF) != 0;
                    List<AttrSpec> attrs = new ArrayList<>();
                    int attrGuard = 0;
                    while (p[0] < end && attrGuard++ < 512) {
                        int attrName = (int) readUleb128(abbrev.buf, p, end);
                        int attrForm = (int) readUleb128(abbrev.buf, p, end);
                        if (attrName == 0 && attrForm == 0) break;
                        long implicit = 0;
                        if (attrForm == DW_FORM_implicit_const) {
                            implicit = readSleb128(abbrev.buf, p, end);
                        }
                        attrs.add(new AttrSpec(attrName, attrForm, implicit));
                    }
                    map.put(code, new AbbrevDecl(code, tag, hasChildren, List.copyOf(attrs)));
                }
                return map;
            });
        }

        private void parseCuDies(int cuRelStart, int startPos, int cuEnd, int version, boolean is64,
                                 int offsetSize, int addrSize, Map<Integer, AbbrevDecl> abbrevTable) {
            int[] p = { startPos };
            Deque<ScopeEntry> stack = new ArrayDeque<>();
            long strOffsetsBase = detectTableHeaderBase(strOffsets, version, offsetSize);
            long addrBase = detectTableHeaderBase(addrSec, version, offsetSize);

            while (p[0] < cuEnd && totalDies < MAX_DIES) {
                long dieRelOffset = p[0] - info.off;
                int code = (int) readUleb128(info.buf, p, cuEnd);
                if (code == 0) {
                    if (!stack.isEmpty()) stack.pop();
                    continue;
                }
                AbbrevDecl decl = abbrevTable.get(code);
                if (decl == null) break;
                totalDies++;

                // Temporary parsed attributes of interest for this DIE
                String aName = null;
                String aLinkageName = null;
                long aLowPc = 0;
                boolean hasLowPc = false;
                long aTypeRef = -1;
                long aSpecRef = -1;
                long aByteSize = -1;
                int aEncoding = -1;
                boolean aDecl = false;
                boolean aArtificial = false;
                long aConstVal = 0;
                boolean hasConstVal = false;
                long aUpperBound = -1;
                long aCount = -1;
                long aMemberLoc = 0;
                boolean hasMemberLoc = false;
                byte[] aLocationExpr = null;
                byte[] aFrameBaseExpr = null;

                boolean badForm = false;
                for (var attr : decl.attrs) {
                    if (p[0] > cuEnd) { badForm = true; break; }
                    int form = attr.form;
                    int indirectGuard = 0;
                    while (form == DW_FORM_indirect && indirectGuard++ < 4) {
                        form = (int) readUleb128(info.buf, p, cuEnd);
                    }
                    AttrVal val = readAttrValue(form, attr.implicitConst, p, cuEnd, cuRelStart, version,
                        offsetSize, addrSize, strOffsetsBase, addrBase);
                    if (val == null) { badForm = true; break; }

                    switch (attr.name) {
                        case DW_AT_name -> { if (val.str != null) aName = val.str; }
                        case DW_AT_linkage_name, DW_AT_MIPS_linkage_name -> { if (val.str != null) aLinkageName = val.str; }
                        case DW_AT_low_pc -> { if (val.hasNum) { aLowPc = val.num; hasLowPc = true; } }
                        case DW_AT_type -> { if (val.hasNum) aTypeRef = val.num; }
                        case DW_AT_specification, DW_AT_abstract_origin -> { if (val.hasNum && aSpecRef < 0) aSpecRef = val.num; }
                        case DW_AT_byte_size -> { if (val.hasNum) aByteSize = val.num; }
                        case DW_AT_encoding -> { if (val.hasNum) aEncoding = (int) val.num; }
                        case DW_AT_declaration -> { aDecl = val.hasNum && val.num != 0; }
                        case DW_AT_artificial -> { aArtificial = val.hasNum && val.num != 0; }
                        case DW_AT_const_value -> { if (val.hasNum) { aConstVal = val.num; hasConstVal = true; } }
                        case DW_AT_upper_bound -> { if (val.hasNum) aUpperBound = val.num; }
                        case DW_AT_count -> { if (val.hasNum) aCount = val.num; }
                        case DW_AT_data_member_location -> {
                            if (val.hasNum) {
                                aMemberLoc = val.num;
                                hasMemberLoc = true;
                            } else if (val.bytes != null) {
                                Long off = evalMemberLocExpr(val.bytes);
                                if (off != null) { aMemberLoc = off; hasMemberLoc = true; }
                            }
                        }
                        case DW_AT_location -> { if (val.bytes != null) aLocationExpr = val.bytes; }
                        case DW_AT_frame_base -> { if (val.bytes != null) aFrameBaseExpr = val.bytes; }
                        case DW_AT_str_offsets_base -> {
                            if (decl.tag == DW_TAG_compile_unit && val.hasNum) strOffsetsBase = val.num;
                        }
                        case DW_AT_addr_base -> {
                            if (decl.tag == DW_TAG_compile_unit && val.hasNum) addrBase = val.num;
                        }
                        default -> {}
                    }
                }
                if (badForm) break;

                Object pushedCtx = null;
                switch (decl.tag) {
                    case DW_TAG_base_type, DW_TAG_typedef, DW_TAG_pointer_type, DW_TAG_reference_type,
                         DW_TAG_rvalue_reference_type, DW_TAG_const_type, DW_TAG_volatile_type,
                         DW_TAG_restrict_type, DW_TAG_subroutine_type, DW_TAG_array_type -> {
                        var td = new TypeDie(decl.tag);
                        td.name = aName;
                        td.typeRef = aTypeRef;
                        td.byteSize = aByteSize;
                        td.encoding = aEncoding;
                        td.declaration = aDecl;
                        types.put(dieRelOffset, td);
                        if (decl.tag == DW_TAG_array_type) pushedCtx = td;
                    }
                    case DW_TAG_subrange_type -> {
                        if (!stack.isEmpty() && stack.peek().ctx instanceof TypeDie arr && arr.tag == DW_TAG_array_type) {
                            long cnt = aCount >= 0 ? aCount : (aUpperBound >= 0 ? aUpperBound + 1 : -1);
                            if (cnt > 0 && cnt <= 1_000_000 && arr.arrayCount < 0) {
                                arr.arrayCount = cnt;
                            }
                        }
                    }
                    case DW_TAG_structure_type, DW_TAG_class_type, DW_TAG_union_type -> {
                        var td = new TypeDie(decl.tag);
                        td.name = aName;
                        td.byteSize = aByteSize;
                        td.declaration = aDecl;
                        td.members = new ArrayList<>();
                        types.put(dieRelOffset, td);
                        if (!aDecl && structList.size() < MAX_TYPES_OUT * 4) structList.add(td);
                        pushedCtx = td;
                    }
                    case DW_TAG_member -> {
                        if (!stack.isEmpty() && stack.peek().ctx instanceof TypeDie parent && parent.members != null) {
                            if (aName != null && !aName.isEmpty()) {
                                long mOff = hasMemberLoc ? aMemberLoc : 0L;
                                parent.members.add(new MemberDie(aName, aTypeRef, mOff));
                            }
                        }
                    }
                    case DW_TAG_enumeration_type -> {
                        var td = new TypeDie(decl.tag);
                        td.name = aName;
                        td.typeRef = aTypeRef;
                        td.byteSize = aByteSize;
                        td.declaration = aDecl;
                        td.enumerators = new ArrayList<>();
                        types.put(dieRelOffset, td);
                        if (!aDecl && enumList.size() < MAX_TYPES_OUT * 4) enumList.add(td);
                        pushedCtx = td;
                    }
                    case DW_TAG_enumerator -> {
                        if (!stack.isEmpty() && stack.peek().ctx instanceof TypeDie parent && parent.enumerators != null) {
                            if (aName != null && !aName.isEmpty() && hasConstVal) {
                                parent.enumerators.add(new EnumItem(aName, aConstVal));
                            }
                        }
                    }
                    case DW_TAG_subprogram -> {
                        var sp = new SubprogramDie(dieRelOffset);
                        sp.name = aName;
                        sp.linkageName = aLinkageName;
                        sp.lowPc = aLowPc;
                        sp.hasLowPc = hasLowPc;
                        sp.retTypeRef = aTypeRef;
                        sp.specRef = aSpecRef;
                        sp.declaration = aDecl;
                        sp.frameBaseIsCfa = isFrameBaseCfa(aFrameBaseExpr);
                        subprogramsByOff.put(dieRelOffset, sp);
                        pushedCtx = sp;
                    }
                    case DW_TAG_formal_parameter, DW_TAG_variable -> {
                        SubprogramDie fn = findEnclosingSubprogram(stack);
                        if (fn != null) {
                            boolean isDirectParam = decl.tag == DW_TAG_formal_parameter
                                    && !stack.isEmpty() && stack.peek().ctx == fn;
                            var vd = new VarDie(isDirectParam);
                            vd.name = aName;
                            vd.typeRef = aTypeRef;
                            vd.artificial = aArtificial;
                            if (aLocationExpr != null) {
                                Long[] loc = parseStackLocation(aLocationExpr);
                                if (loc != null) {
                                    vd.hasSlot = true;
                                    vd.fbregOffset = loc[0];
                                    vd.usesFbreg = loc[1] != 0;
                                }
                            }
                            if (isDirectParam) fn.params.add(vd);
                            else fn.vars.add(vd);
                        }
                    }
                    default -> {}
                }

                if (decl.hasChildren) {
                    if (stack.size() < MAX_DEPTH) {
                        stack.push(new ScopeEntry(decl.tag, pushedCtx));
                    } else {
                        break;
                    }
                }
            }
        }

        private static SubprogramDie findEnclosingSubprogram(Deque<ScopeEntry> stack) {
            for (var e : stack) {
                if (e.ctx instanceof SubprogramDie sp) return sp;
            }
            return null;
        }

        private record AttrVal(String str, long num, boolean hasNum, byte[] bytes) {
            static final AttrVal SKIP = new AttrVal(null, 0, false, null);
            static AttrVal ofStr(String s) { return new AttrVal(s, 0, false, null); }
            static AttrVal ofNum(long v) { return new AttrVal(null, v, true, null); }
            static AttrVal ofBytes(byte[] b) { return new AttrVal(null, 0, false, b); }
        }

        private AttrVal readAttrValue(int form, long implicitConst, int[] p, int cuEnd, int cuRelStart,
                                      int version, int offsetSize, int addrSize,
                                      long strOffsetsBase, long addrBase) {
            switch (form) {
                case DW_FORM_addr -> {
                    if (p[0] + addrSize > cuEnd) return null;
                    long v = addrSize == 8 ? infoBb.getLong(p[0]) : Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += addrSize;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_data1 -> {
                    if (p[0] + 1 > cuEnd) return null;
                    return AttrVal.ofNum(info.buf[p[0]++] & 0xFFL);
                }
                case DW_FORM_data2 -> {
                    if (p[0] + 2 > cuEnd) return null;
                    long v = Short.toUnsignedLong(infoBb.getShort(p[0]));
                    p[0] += 2;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_data4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    long v = Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += 4;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_data8 -> {
                    if (p[0] + 8 > cuEnd) return null;
                    long v = infoBb.getLong(p[0]);
                    p[0] += 8;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_data16 -> {
                    if (p[0] + 16 > cuEnd) return null;
                    p[0] += 16;
                    return AttrVal.SKIP;
                }
                case DW_FORM_udata -> {
                    return AttrVal.ofNum(readUleb128(info.buf, p, cuEnd));
                }
                case DW_FORM_sdata -> {
                    return AttrVal.ofNum(readSleb128(info.buf, p, cuEnd));
                }
                case DW_FORM_flag -> {
                    if (p[0] + 1 > cuEnd) return null;
                    return AttrVal.ofNum(info.buf[p[0]++] != 0 ? 1L : 0L);
                }
                case DW_FORM_flag_present -> {
                    return AttrVal.ofNum(1L);
                }
                case DW_FORM_implicit_const -> {
                    return AttrVal.ofNum(implicitConst);
                }
                case DW_FORM_string -> {
                    int start = p[0];
                    while (p[0] < cuEnd && info.buf[p[0]] != 0) p[0]++;
                    String s = new String(info.buf, start, p[0] - start, StandardCharsets.UTF_8);
                    if (p[0] < cuEnd) p[0]++;
                    return AttrVal.ofStr(s);
                }
                case DW_FORM_strp -> {
                    if (p[0] + offsetSize > cuEnd) return null;
                    long off = readOffset(infoBb, p[0], offsetSize);
                    p[0] += offsetSize;
                    return AttrVal.ofStr(readStringSlice(str, off));
                }
                case DW_FORM_line_strp -> {
                    if (p[0] + offsetSize > cuEnd) return null;
                    long off = readOffset(infoBb, p[0], offsetSize);
                    p[0] += offsetSize;
                    return AttrVal.ofStr(readStringSlice(lineStr, off));
                }
                case DW_FORM_strx -> {
                    long idx = readUleb128(info.buf, p, cuEnd);
                    return AttrVal.ofStr(readIndexedString(idx, strOffsetsBase, offsetSize));
                }
                case DW_FORM_strx1 -> {
                    if (p[0] + 1 > cuEnd) return null;
                    long idx = info.buf[p[0]++] & 0xFFL;
                    return AttrVal.ofStr(readIndexedString(idx, strOffsetsBase, offsetSize));
                }
                case DW_FORM_strx2 -> {
                    if (p[0] + 2 > cuEnd) return null;
                    long idx = Short.toUnsignedLong(infoBb.getShort(p[0]));
                    p[0] += 2;
                    return AttrVal.ofStr(readIndexedString(idx, strOffsetsBase, offsetSize));
                }
                case DW_FORM_strx3 -> {
                    if (p[0] + 3 > cuEnd) return null;
                    long idx = (info.buf[p[0]] & 0xFFL)
                            | ((info.buf[p[0] + 1] & 0xFFL) << 8)
                            | ((info.buf[p[0] + 2] & 0xFFL) << 16);
                    p[0] += 3;
                    return AttrVal.ofStr(readIndexedString(idx, strOffsetsBase, offsetSize));
                }
                case DW_FORM_strx4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    long idx = Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += 4;
                    return AttrVal.ofStr(readIndexedString(idx, strOffsetsBase, offsetSize));
                }
                case DW_FORM_addrx -> {
                    long idx = readUleb128(info.buf, p, cuEnd);
                    return readIndexedAddr(idx, addrBase, addrSize);
                }
                case DW_FORM_addrx1 -> {
                    if (p[0] + 1 > cuEnd) return null;
                    long idx = info.buf[p[0]++] & 0xFFL;
                    return readIndexedAddr(idx, addrBase, addrSize);
                }
                case DW_FORM_addrx2 -> {
                    if (p[0] + 2 > cuEnd) return null;
                    long idx = Short.toUnsignedLong(infoBb.getShort(p[0]));
                    p[0] += 2;
                    return readIndexedAddr(idx, addrBase, addrSize);
                }
                case DW_FORM_addrx3 -> {
                    if (p[0] + 3 > cuEnd) return null;
                    long idx = (info.buf[p[0]] & 0xFFL)
                            | ((info.buf[p[0] + 1] & 0xFFL) << 8)
                            | ((info.buf[p[0] + 2] & 0xFFL) << 16);
                    p[0] += 3;
                    return readIndexedAddr(idx, addrBase, addrSize);
                }
                case DW_FORM_addrx4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    long idx = Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += 4;
                    return readIndexedAddr(idx, addrBase, addrSize);
                }
                case DW_FORM_ref1 -> {
                    if (p[0] + 1 > cuEnd) return null;
                    return AttrVal.ofNum(cuRelStart + (info.buf[p[0]++] & 0xFFL));
                }
                case DW_FORM_ref2 -> {
                    if (p[0] + 2 > cuEnd) return null;
                    long rel = Short.toUnsignedLong(infoBb.getShort(p[0]));
                    p[0] += 2;
                    return AttrVal.ofNum(cuRelStart + rel);
                }
                case DW_FORM_ref4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    long rel = Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += 4;
                    return AttrVal.ofNum(cuRelStart + rel);
                }
                case DW_FORM_ref8 -> {
                    if (p[0] + 8 > cuEnd) return null;
                    long rel = infoBb.getLong(p[0]);
                    p[0] += 8;
                    return AttrVal.ofNum(cuRelStart + rel);
                }
                case DW_FORM_ref_udata -> {
                    return AttrVal.ofNum(cuRelStart + readUleb128(info.buf, p, cuEnd));
                }
                case DW_FORM_ref_addr -> {
                    int sz = (version == 2) ? addrSize : offsetSize;
                    if (p[0] + sz > cuEnd) return null;
                    long v = sz == 8 ? infoBb.getLong(p[0]) : Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += sz;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_ref_sig8 -> {
                    if (p[0] + 8 > cuEnd) return null;
                    long v = infoBb.getLong(p[0]);
                    p[0] += 8;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_sec_offset -> {
                    if (p[0] + offsetSize > cuEnd) return null;
                    long v = readOffset(infoBb, p[0], offsetSize);
                    p[0] += offsetSize;
                    return AttrVal.ofNum(v);
                }
                case DW_FORM_exprloc, DW_FORM_block -> {
                    long len = readUleb128(info.buf, p, cuEnd);
                    return readBlock(p, cuEnd, len);
                }
                case DW_FORM_block1 -> {
                    if (p[0] + 1 > cuEnd) return null;
                    long len = info.buf[p[0]++] & 0xFFL;
                    return readBlock(p, cuEnd, len);
                }
                case DW_FORM_block2 -> {
                    if (p[0] + 2 > cuEnd) return null;
                    long len = Short.toUnsignedLong(infoBb.getShort(p[0]));
                    p[0] += 2;
                    return readBlock(p, cuEnd, len);
                }
                case DW_FORM_block4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    long len = Integer.toUnsignedLong(infoBb.getInt(p[0]));
                    p[0] += 4;
                    return readBlock(p, cuEnd, len);
                }
                case DW_FORM_ref_sup4 -> {
                    if (p[0] + 4 > cuEnd) return null;
                    p[0] += 4;
                    return AttrVal.SKIP;
                }
                case DW_FORM_ref_sup8 -> {
                    if (p[0] + 8 > cuEnd) return null;
                    p[0] += 8;
                    return AttrVal.SKIP;
                }
                case DW_FORM_strp_sup -> {
                    if (p[0] + offsetSize > cuEnd) return null;
                    p[0] += offsetSize;
                    return AttrVal.SKIP;
                }
                case DW_FORM_loclistx, DW_FORM_rnglistx -> {
                    readUleb128(info.buf, p, cuEnd);
                    return AttrVal.SKIP;
                }
                default -> {
                    return null;
                }
            }
        }

        private AttrVal readBlock(int[] p, int cuEnd, long len) {
            if (len < 0 || p[0] + len > cuEnd) return null;
            int n = (int) len;
            byte[] b = (n <= 4096) ? Arrays.copyOfRange(info.buf, p[0], p[0] + n) : new byte[0];
            p[0] += n;
            return AttrVal.ofBytes(b);
        }

        private String readStringSlice(Slice s, long offset) {
            if (s == null || offset < 0 || offset >= s.len) return null;
            return readCString(s.buf, s.off + (int) offset, s.end());
        }

        private String readIndexedString(long idx, long base, int offsetSize) {
            if (strOffsets == null || str == null || idx < 0) return null;
            long pos = base + idx * offsetSize;
            if (pos < 0 || pos + offsetSize > strOffsets.len) return null;
            var bb = ByteBuffer.wrap(strOffsets.buf).order(ByteOrder.LITTLE_ENDIAN);
            long strOff = readOffset(bb, strOffsets.off + (int) pos, offsetSize);
            return readStringSlice(str, strOff);
        }

        private AttrVal readIndexedAddr(long idx, long base, int addrSize) {
            if (addrSec == null || idx < 0) return AttrVal.SKIP;
            long pos = base + idx * addrSize;
            if (pos < 0 || pos + addrSize > addrSec.len) return AttrVal.SKIP;
            var bb = ByteBuffer.wrap(addrSec.buf).order(ByteOrder.LITTLE_ENDIAN);
            long v = addrSize == 8
                    ? bb.getLong(addrSec.off + (int) pos)
                    : Integer.toUnsignedLong(bb.getInt(addrSec.off + (int) pos));
            return AttrVal.ofNum(v);
        }

        private static long detectTableHeaderBase(Slice sec, int version, int offsetSize) {
            if (sec == null || version < 5 || sec.len < 8) return 0;
            var bb = ByteBuffer.wrap(sec.buf).order(ByteOrder.LITTLE_ENDIAN);
            long firstLen = Integer.toUnsignedLong(bb.getInt(sec.off));
            if (firstLen == 0xFFFFFFFFL && sec.len >= 16) {
                int ver = Short.toUnsignedInt(bb.getShort(sec.off + 12));
                if (ver == 5) return 16;
            } else if (firstLen > 0 && firstLen < 0xFFFFFF00L) {
                int ver = Short.toUnsignedInt(bb.getShort(sec.off + 4));
                if (ver == 5) return 8;
            }
            return 0;
        }

        private static boolean isFrameBaseCfa(byte[] expr) {
            return expr != null && expr.length == 1 && (expr[0] & 0xFF) == DW_OP_call_frame_cfa;
        }

        /** Parse simple stack location expression (`DW_OP_fbreg` or `DW_OP_breg{4,5,6,7,29,31}`). Returns `{offset, isFbreg}` or null. */
        private static Long[] parseStackLocation(byte[] expr) {
            if (expr == null || expr.length < 2) return null;
            int op = expr[0] & 0xFF;
            if (op == DW_OP_fbreg) {
                int[] p = { 1 };
                long off = readSleb128(expr, p, expr.length);
                return new Long[]{ off, 1L };
            }
            if (op == DW_OP_breg4 || op == DW_OP_breg5 || op == DW_OP_breg6
                    || op == DW_OP_breg7 || op == DW_OP_breg29 || op == DW_OP_breg31) {
                int[] p = { 1 };
                long off = readSleb128(expr, p, expr.length);
                return new Long[]{ off, 0L };
            }
            return null;
        }

        private static Long evalMemberLocExpr(byte[] expr) {
            if (expr == null || expr.length == 0) return null;
            int op = expr[0] & 0xFF;
            if (op == DW_OP_plus_uconst && expr.length >= 2) {
                int[] p = { 1 };
                return readUleb128(expr, p, expr.length);
            }
            if (op >= 0x30 && op <= 0x4F) return (long) (op - 0x30); // DW_OP_lit0..DW_OP_lit31
            return null;
        }

        private DwarfData buildOutput() {
            int wordSize = image.bits() == 32 ? 4 : 8;
            Map<Long, String> functions = new LinkedHashMap<>();
            Map<Long, Map<String, String>> funcLocals = new LinkedHashMap<>();
            Map<Long, String> funcSignatures = new LinkedHashMap<>();
            List<String> structDefs = new ArrayList<>();
            List<String> enumDefs = new ArrayList<>();

            // 1. Emit struct / union definitions
            Set<String> seenStructs = new HashSet<>();
            for (var sd : structList) {
                if (structDefs.size() >= MAX_TYPES_OUT) break;
                if (sd.name == null || sd.name.isBlank() || sd.members == null || sd.members.isEmpty()) continue;
                String clean = sanitizeTypeName(sd.name);
                if (clean == null || !seenStructs.add(clean)) continue;
                boolean isUnion = sd.tag == DW_TAG_union_type;
                List<MemberDie> sorted = new ArrayList<>(sd.members);
                if (!isUnion) sorted.sort(Comparator.comparingLong(MemberDie::offset));

                var sb = new StringBuilder(isUnion ? "union " : "struct ").append(clean).append(" {\n");
                Set<String> usedFields = new HashSet<>();
                int emitted = 0;
                for (var m : sorted) {
                    String mName = sanitizeFieldName(m.name);
                    if (mName == null) continue;
                    String uniqueName = mName;
                    int dup = 1;
                    while (!usedFields.add(uniqueName)) uniqueName = mName + "_" + (dup++);
                    String fieldDecl = formatStructField(m.typeRef, uniqueName);
                    sb.append("    ").append(fieldDecl).append(";\n");
                    emitted++;
                }
                if (emitted > 0) {
                    sb.append("};");
                    structDefs.add(sb.toString());
                }
            }

            // 2. Emit enum definitions
            Set<String> seenEnums = new HashSet<>();
            for (var ed : enumList) {
                if (enumDefs.size() >= MAX_TYPES_OUT) break;
                if (ed.name == null || ed.name.isBlank() || ed.enumerators == null || ed.enumerators.isEmpty()) continue;
                String clean = sanitizeTypeName(ed.name);
                if (clean == null || !seenEnums.add(clean)) continue;
                var sb = new StringBuilder("enum ").append(clean).append(" {\n");
                Set<String> usedKeys = new HashSet<>();
                int emitted = 0;
                for (var item : ed.enumerators) {
                    String k = sanitizeFieldName(item.name);
                    if (k == null || !usedKeys.add(k)) continue;
                    if (emitted > 0) sb.append(",\n");
                    sb.append("    ").append(k).append(" = ").append(item.value);
                    emitted++;
                }
                if (emitted > 0) {
                    sb.append("\n};");
                    enumDefs.add(sb.toString());
                }
            }

            // 3. Emit functions, prototypes, and local stack slot names
            for (var sp : subprogramsByOff.values()) {
                if (sp.declaration || !sp.hasLowPc || sp.lowPc == 0) continue;
                long rva = sp.lowPc >= image.base() ? sp.lowPc - image.base() : sp.lowPc;
                if (rva < 0) continue;

                // Inherit name / return type from DW_AT_specification / DW_AT_abstract_origin if needed
                SubprogramDie spec = sp.specRef >= 0 ? subprogramsByOff.get(sp.specRef) : null;
                String rawName = firstNonEmpty(sp.linkageName, sp.name,
                    spec != null ? spec.linkageName : null, spec != null ? spec.name : null);
                if (rawName == null || rawName.isBlank()) continue;
                String demangled = Demangler.demangle(rawName);
                functions.putIfAbsent(rva, demangled);

                long retRef = sp.retTypeRef >= 0 ? sp.retTypeRef : (spec != null ? spec.retTypeRef : -1);
                String retType = retRef >= 0 ? resolveTypeName(retRef, true, 0) : "void";
                StringBuilder proto = new StringBuilder();
                proto.append(retType).append(' ').append(demangled).append('(');
                int pIdx = 0;
                for (var param : sp.params) {
                    if (param.artificial) continue;
                    if (pIdx > 0) proto.append(", ");
                    String pType = param.typeRef >= 0 ? resolveTypeName(param.typeRef, true, 0) : "uint64_t";
                    String pName = sanitizeLocalName(param.name);
                    if (pName == null) pName = "arg" + pIdx;
                    proto.append(pType).append(' ').append(pName);
                    pIdx++;
                }
                if (pIdx == 0) proto.append("void");
                proto.append(')');
                funcSignatures.putIfAbsent(rva, proto.toString());

                // Collect local stack variables & stack-homed parameters
                Map<String, String> locals = new LinkedHashMap<>();
                Set<String> usedLocalNames = new HashSet<>();
                List<VarDie> allVars = new ArrayList<>(sp.params.size() + sp.vars.size());
                allVars.addAll(sp.params);
                allVars.addAll(sp.vars);
                for (var v : allVars) {
                    if (!v.hasSlot || v.name == null || v.name.isBlank()) continue;
                    String cleanName = sanitizeLocalName(v.name);
                    if (cleanName == null) continue;
                    long pos = (v.usesFbreg && sp.frameBaseIsCfa) ? (v.fbregOffset + wordSize) : v.fbregOffset;
                    String slot = Effects.slotName(pos);
                    if (!locals.containsKey(slot) && usedLocalNames.add(cleanName)) {
                        locals.put(slot, cleanName);
                    }
                }
                if (!locals.isEmpty()) {
                    funcLocals.put(rva, Collections.unmodifiableMap(locals));
                }
            }

            return new DwarfData(
                Collections.unmodifiableMap(functions),
                Collections.unmodifiableMap(funcLocals),
                Collections.unmodifiableMap(funcSignatures),
                List.copyOf(structDefs),
                List.copyOf(enumDefs),
                cuCount
            );
        }

        private String formatStructField(long typeRef, String fieldName) {
            TypeDie td = unwrapQualifiers(typeRef, 0);
            if (td != null && td.tag == DW_TAG_array_type) {
                String elem = td.typeRef >= 0 ? resolveTypeName(td.typeRef, false, 1) : "uint8_t";
                long cnt = td.arrayCount > 0 ? td.arrayCount : 1;
                return elem + " " + fieldName + "[" + cnt + "]";
            }
            String ty = typeRef >= 0 ? resolveTypeName(typeRef, false, 0) : "uint64_t";
            return ty + " " + fieldName;
        }

        private TypeDie unwrapQualifiers(long typeRef, int depth) {
            if (typeRef < 0 || depth > 12) return null;
            TypeDie td = types.get(typeRef);
            if (td == null) return null;
            if (td.tag == DW_TAG_const_type || td.tag == DW_TAG_volatile_type || td.tag == DW_TAG_restrict_type) {
                return unwrapQualifiers(td.typeRef, depth + 1);
            }
            return td;
        }

        private String resolveTypeName(long typeRef, boolean keepConst, int depth) {
            if (typeRef < 0 || depth > 16) return "void*";
            TypeDie td = types.get(typeRef);
            if (td == null) return "uint64_t";
            return switch (td.tag) {
                case DW_TAG_base_type -> normalizeBaseType(td);
                case DW_TAG_pointer_type, DW_TAG_reference_type, DW_TAG_rvalue_reference_type -> {
                    if (td.typeRef < 0) yield "void*";
                    TypeDie target = unwrapQualifiers(td.typeRef, depth + 1);
                    if (target != null && target.tag == DW_TAG_subroutine_type) yield "void*";
                    String inner = resolveTypeName(td.typeRef, keepConst, depth + 1);
                    yield inner + "*";
                }
                case DW_TAG_const_type -> {
                    String inner = td.typeRef >= 0 ? resolveTypeName(td.typeRef, keepConst, depth + 1) : "void";
                    yield (keepConst && !inner.startsWith("const ")) ? "const " + inner : inner;
                }
                case DW_TAG_volatile_type, DW_TAG_restrict_type ->
                        td.typeRef >= 0 ? resolveTypeName(td.typeRef, keepConst, depth + 1) : "void";
                case DW_TAG_typedef -> {
                    String clean = sanitizeTypeName(td.name);
                    if (clean != null && isKnownCStdType(clean)) yield clean;
                    if (td.typeRef >= 0) yield resolveTypeName(td.typeRef, keepConst, depth + 1);
                    yield clean != null ? clean : "uint64_t";
                }
                case DW_TAG_structure_type, DW_TAG_class_type, DW_TAG_union_type -> {
                    String clean = sanitizeTypeName(td.name);
                    yield clean != null ? clean : "uint64_t";
                }
                case DW_TAG_enumeration_type -> {
                    if (!keepConst) {
                        if (td.typeRef >= 0) yield resolveTypeName(td.typeRef, false, depth + 1);
                        yield switch ((int) td.byteSize) {
                            case 1 -> "uint8_t";
                            case 2 -> "uint16_t";
                            case 8 -> "int64_t";
                            default -> "int32_t";
                        };
                    }
                    String clean = sanitizeTypeName(td.name);
                    yield clean != null ? clean : "int32_t";
                }
                case DW_TAG_array_type -> {
                    String elem = td.typeRef >= 0 ? resolveTypeName(td.typeRef, keepConst, depth + 1) : "uint8_t";
                    yield elem + "*";
                }
                case DW_TAG_subroutine_type -> "void*";
                default -> "uint64_t";
            };
        }

        private static String normalizeBaseType(TypeDie td) {
            if (td.encoding == DW_ATE_boolean) return "bool";
            if (td.encoding == DW_ATE_address) return "void*";
            if (td.encoding == DW_ATE_float) return td.byteSize == 4 ? "float" : "double";
            if (td.encoding == DW_ATE_signed_char) return "char";
            if (td.encoding == DW_ATE_unsigned_char) return "uint8_t";
            if (td.encoding == DW_ATE_signed) {
                return switch ((int) td.byteSize) {
                    case 1 -> "int8_t";
                    case 2 -> "int16_t";
                    case 4 -> "int32_t";
                    case 8 -> "int64_t";
                    default -> "int64_t";
                };
            }
            if (td.encoding == DW_ATE_unsigned) {
                return switch ((int) td.byteSize) {
                    case 1 -> "uint8_t";
                    case 2 -> "uint16_t";
                    case 4 -> "uint32_t";
                    case 8 -> "uint64_t";
                    default -> "uint64_t";
                };
            }
            if (td.name != null) {
                String n = td.name.strip();
                if (n.equals("char") || n.equals("signed char")) return "char";
                if (n.equals("unsigned char") || n.equals("u8")) return "uint8_t";
                if (n.equals("short") || n.equals("i16")) return "int16_t";
                if (n.equals("unsigned short") || n.equals("u16")) return "uint16_t";
                if (n.equals("int") || n.equals("i32")) return "int32_t";
                if (n.equals("unsigned int") || n.equals("u32")) return "uint32_t";
                if (n.equals("long") || n.equals("long long") || n.equals("i64")) return "int64_t";
                if (n.equals("unsigned long") || n.equals("unsigned long long") || n.equals("u64")) return "uint64_t";
                if (n.equals("float") || n.equals("f32")) return "float";
                if (n.equals("double") || n.equals("f64")) return "double";
                if (n.equals("bool") || n.equals("_Bool")) return "bool";
            }
            return switch ((int) td.byteSize) {
                case 1 -> "uint8_t";
                case 2 -> "uint16_t";
                case 4 -> "uint32_t";
                default -> "uint64_t";
            };
        }

        private static boolean isKnownCStdType(String name) {
            return switch (name) {
                case "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
                     "int64_t", "uint64_t", "size_t", "ssize_t", "uintptr_t", "intptr_t", "bool", "char" -> true;
                default -> false;
            };
        }
    }

    private static String firstNonEmpty(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }

    private static String sanitizeTypeName(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.strip().replaceAll("[^A-Za-z0-9_]", "_");
        return clean.matches("[A-Za-z_]\\w{0,60}") ? clean : null;
    }

    private static String sanitizeFieldName(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.strip().replaceAll("[^A-Za-z0-9_]", "_");
        return clean.matches("[A-Za-z_]\\w{0,55}") ? clean : null;
    }

    private static String sanitizeLocalName(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.strip().replaceAll("[^A-Za-z0-9_]", "_");
        if (!clean.matches("[a-zA-Z_][a-zA-Z0-9_]{0,55}")) return null;
        if (clean.matches("(local|stack)_.*")) return "var_" + clean;
        return clean;
    }

    private static long readOffset(ByteBuffer bb, int pos, int offsetSize) {
        return offsetSize == 8 ? bb.getLong(pos) : Integer.toUnsignedLong(bb.getInt(pos));
    }

    private static long readUleb128(byte[] buf, int[] p, int limit) {
        long result = 0;
        int shift = 0;
        while (p[0] < limit) {
            int b = buf[p[0]++] & 0xFF;
            if (shift < 64) result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
            if (shift > 70) break;
        }
        return result;
    }

    private static long readSleb128(byte[] buf, int[] p, int limit) {
        long result = 0;
        int shift = 0;
        int b = 0;
        while (p[0] < limit) {
            b = buf[p[0]++] & 0xFF;
            if (shift < 64) result |= (long) (b & 0x7F) << shift;
            shift += 7;
            if ((b & 0x80) == 0) break;
            if (shift > 70) break;
        }
        if (shift < 64 && (b & 0x40) != 0) {
            result |= (~0L << shift);
        }
        return result;
    }

    private static String readCString(byte[] data, int off, int limit) {
        if (off < 0 || off >= limit || off >= data.length) return "";
        int end = off;
        int max = Math.min(limit, data.length);
        while (end < max && data[end] != 0) end++;
        return new String(data, off, end - off, StandardCharsets.UTF_8);
    }
}
