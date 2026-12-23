package omb;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.LongUnaryOperator;

/** Closed arithmetic fixtures only. Do not execute any bytes or C from a user file. */
public final class SemanticChecks {
    private SemanticChecks() {}
    record Example(String name,String bytes,LongUnaryOperator expected) {}
    static final List<Example> CASES=List.of(
        new Example("low","b17f4889c8c3",x -> (x & ~255L) | 127),
        new Example("high","b55a4889c8c3",x -> (x & ~0xff00L) | 0x5a00),
        new Example("word","66b9efbe4889c8c3",x -> (x & ~65535L) | 0xbeef),
        new Example("dword","89c8c3",x -> x & 0xffffffffL),
        new Example("byte_add","4889c80401c3",x -> (x&~255L)|((x+1)&255)),
        new Example("byte_add_join","4889c8eb000401c3",x -> (x&~255L)|((x+1)&255)),
        new Example("high_add","4889c880c401c3",x -> (x&~0xff00L)|((x+256)&0xff00)),
        new Example("word_add","4889c86683c001c3",x -> (x&~65535L)|((x+1)&65535)),
        new Example("shift","4889c848c1e00dc3",x -> x<<13),
        new Example("stack","4883ec1848894c2408c644240955488b4424084883c418c3",
            x -> (x&~0xff00L)|0x5500),
        new Example("cross","4883ec1848894c2408eb00c644240955488b4424084883c418c3",
            x -> (x&~0xff00L)|0x5500),
        new Example("branch","4889c84885c974044883c007c3",x -> x==0 ? 0 : x+7),
        new Example("sign","4863c1c3",x -> (int)x)
    );
    static Image fixture(String hex) {
        byte[] bytes=HexFormat.of().parseHex(hex);
        return new Image("fixture",bytes,0,0,hex,
            List.of(new Image.Range(0,0,bytes.length,Image.Origin.UNWIND)));
    }
    static String decompile(String hex) {
        var img=fixture(hex);
        var flow=Flow.build(Listing.decode(img,img.ranges().getFirst()),img);
        var result=SsaDecompiler.emit(img,flow,new Symbols(img),Map.of(),Map.of(),Map.of(),new Types(),null);
        var code=new StringBuilder();
        for (var r:result.rows()) if (!r.text().startsWith("//")) code.append(r.text()).append('\n');
        return code.toString();
    }
    public static void main(String[] args) throws Exception {
        verifyInputs();
        var dir=Path.of(args[0]).toAbsolutePath();
        Files.createDirectories(dir);
        var values=new ArrayList<>(List.of(0L,1L,-1L,255L,256L,0xffffL,0xffffffffL,Long.MIN_VALUE,Long.MAX_VALUE));
        new SplittableRandom(246819).longs(512).forEach(values::add);
        var src=new StringBuilder("#include <stdint.h>\n#include <stdbool.h>\n");
        var tests=new StringBuilder("int check(void){\n");
        int i=0;
        for (var item:CASES) {
            String code=decompile(item.bytes()).replaceFirst("\\bstart\\(","test_"+item.name()+"(");
            System.out.println(item.name()+": "+code);
            src.append(code);
            src.append("static const uint64_t vec").append(i).append("[][2]={\n");
            for (long x:values) src.append("{0x%xULL,0x%xULL},\n".formatted(x,item.expected().applyAsLong(x)));
            src.append("};\n");
            tests.append("for(int j=0;j<%d;j++) if(test_%s(vec%d[j][0])!=vec%d[j][1]) return %d;\n"
                .formatted(values.size(),item.name(),i,i,i+1));
            i++;
        }
        if (args.length==1) return;
        Files.writeString(dir.resolve("checks.c"),src.append(tests).append("return 0;}\n"));
        for (String opt:List.of("-O0","-O2")) {
            run(dir,args[1],"clang","-std=c11",opt,"-Wall","-Werror","-ffreestanding","-c","checks.c","-o","checks.obj");
            run(dir,args[1],"lld-link","/nodefaultlib","/entry:check","/subsystem:console","/out:checks.exe","checks.obj");
            run(dir,dir.toString(),"checks");
            System.out.printf("PASS %s: %d arithmetic fixtures x %d independent inputs%n",opt,i,values.size());
        }
    }
    private static void verifyInputs() {
        if (AbiAnalyzer.analyze(fixture("4531c94889c8c3"),0).totalArgs()!=1)
            throw new AssertionError("Zeroing r9d introduced a fourth parameter");
        if (AbiAnalyzer.analyze(fixture("48894c24384889c8c3"),0).totalArgs()!=1)
            throw new AssertionError("Stack write misclassified as seventh parameter");
        if (AbiAnalyzer.analyze(fixture("488b442438c3"),0).stackArgs()!=3)
            throw new AssertionError("Real stack read did not preserve ABI position 7");
        Image scratch=fixture("4c89d0c3");
        var unit=SsaDecompiler.emitCompilable(scratch,Flow.build(Listing.decode(scratch,
            scratch.ranges().getFirst()),scratch),new Symbols(scratch),Map.of(),Map.of(),Map.of(),new Types(),null);
        if (!unit.params().isEmpty() || unit.dynamicallyVerifiable() || !unit.verifyNote().contains("r10"))
            throw new AssertionError("Undefined scratch input was treated as a supported Win64 argument");
        System.out.println("PASS input provenance: zero idiom, stack store vs read, unknown register");
    }
    private static void run(Path dir,String bin,String tool,String... args) throws Exception {
        var cmd=new ArrayList<>(List.of(Path.of(bin,tool+".exe").toString()));
        cmd.addAll(List.of(args));
        var p=new ProcessBuilder(cmd).directory(dir.toFile()).inheritIO().start();
        if (!p.waitFor(30,TimeUnit.SECONDS)) {p.destroyForcibly();throw new IOException("Timeout: "+tool);}
        if (p.exitValue()!=0) throw new AssertionError(tool+" failed: "+p.exitValue());
    }
}
