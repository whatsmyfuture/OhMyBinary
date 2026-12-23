package omb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.app.util.PseudoInstruction;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramContextImpl;

/** Optional oracle: separate JVM, never used to generate SSA or C. */
public final class CrossCheck implements GhidraLaunchable {
    @Override public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        var configuration = new HeadlessGhidraApplicationConfiguration();
        configuration.setInitializeLogging(false);
        Application.initializeApplication(layout, configuration);
        List<Path> jobs;
        try (var paths = Files.walk(Path.of(args[0]))) {
            jobs = paths.filter(p -> p.endsWith("input.hex")).toList();
        }
        if (jobs.isEmpty()) throw new IllegalArgumentException("No inputs to compare");
        for (Path job : jobs) check(job);
        System.out.println("GHIDRA PASS: " + jobs.size() + " input instruction boundary checks");
    }

    private void check(Path file) throws Exception {
        String[] input = Files.readString(file).strip().split("\\s+");
        Arch arch = Arch.valueOf(input[0]);
        byte[] bytes = HexFormat.of().parseHex(input[1]);
        var offsets = Decoder.decode(arch, bytes, false).offsets();
        String id = arch == Arch.AMD64 ? "x86:LE:64:default" : "AARCH64:LE:64:v8A";
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(id));
        var defaults = new ProgramContextImpl(language);
        language.applyContextSettings(defaults);
        var text = new StringBuilder();
        int index = 0;
        for (int start : offsets) {
            if (index != start) throw new IllegalStateException("Boundary mismatch at +" + start);
            var addr = language.getDefaultSpace().getAddress(0x10000L + index);
            var context = new ProcessorContextImpl(language);
            var value = defaults.getDisassemblyContext(addr);
            if (value != null) context.setRegisterValue(value);
            var buf = new ByteMemBufferImpl(addr, Arrays.copyOfRange(bytes, index, bytes.length), false);
            var proto = language.parse(buf, context, false);
            var ins = new PseudoInstruction(addr, proto, buf, context);
            text.append("%04x  %s%n".formatted(index, ins));
            index += ins.getLength();
        }
        if (index != bytes.length) throw new IllegalStateException("Final instruction length mismatch");
        Files.writeString(file.resolveSibling("ghidra.asm.txt"), text.toString());
    }
}
