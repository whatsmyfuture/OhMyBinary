package omb;

import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

final class GraphChecks {
    private GraphChecks() {}
    private static void expect(boolean ok,String why) {if(!ok) throw new AssertionError(why);}
    private static boolean sample(Image image) {
        return image.hash().equals("bf75e81f84e395dc9618600c5d9639aedd65d962e561708aa420582b79399993");
    }
    private static Image fixture(String hex) {
        byte[] bytes=HexFormat.of().parseHex(hex);
        return new Image("test",bytes,0,0,"0123456789abcdef",List.of(
            new Image.Range(0,0,bytes.length,Image.Origin.UNWIND)));
    }
    private static Flow cfg(Image img) {return Flow.build(Listing.decode(img,img.ranges().getFirst()));}
    private static String c(Image img) {
        var rows=new FunctionC(cfg(img),new Symbols(img)).emit().rows();
        return String.join("\n",rows.stream().map(FunctionC.Row::text).toList());
    }
    static void verify(Analysis data) {
        Image diamond=fixture("85c97407b801000000eb05b802000000c3");
        var blocks=cfg(diamond).blocks();
        expect(blocks.size()==4 && blocks.getFirst().taken()==2 && blocks.getFirst().next()==1 &&
            blocks.get(1).taken()==3 && blocks.getLast().next()==-1,"Diamond successors");
        expect(c(diamond).contains("else {") && c(diamond).contains("ecx == 0"),"Conditional not structured");
        Image loop=fixture("ffc183f90972f9c3");
        expect(cfg(loop).blocks().getFirst().taken()==0 && c(loop).contains("do {") &&
            c(loop).contains("while ("),"Lost back edge");
        expect(c(fixture("4883ec2848894c2420488b4424204883c428c3")).contains("local_8"),"Stack position");
        expect(c(fixture("ffe0")).contains("__asm"),"Unresolved jump mislabeled");
        expect(new Symbols(diamond).main==-1,"Invented main");
        System.out.println("PASS diamond, loop, indirect, stack, no false main");
        if (sample(data.image)) {
            expect(data.symbols.name(data.image.entry()).equals("start"),"Entry label");
            expect(data.symbols.main==0x31a0 && data.symbols.rust==0x2f20,"Unexpected wrapper labels: "+
                data.symbols.main+" / "+data.symbols.rust);
            expect(data.incoming.get(data.symbols.main).stream().anyMatch(
                r -> r.from()==0x1b06a && r.kind().equals("call")),"Missing CRT call reference");
            expect(data.incoming.get(data.symbols.rust).stream().anyMatch(
                r -> r.from()==0x31aa && r.kind().equals("addr")),"Missing LEA reference");
        }
        int total=0,missing=0,functions=0,ifs=0,loops=0;
        for (var r:data.image.ranges()) {
            if (r.origin()!=Image.Origin.UNWIND) continue;
            var flow=Flow.build(Listing.decode(data.image,r));
            var result=new FunctionC(flow,data.symbols).emit();
            expect(result.rows().getFirst().text().contains("(") &&
                result.rows().getLast().text().equals("}"),"Malformed function");
            for (var row:result.rows()) {
                expect(r.contains(row.address()),"C source address outside function");
                if (row.text().contains("if (")) ifs++;
                if (row.text().contains("while (")) loops++;
            }
            total+=result.total();
            missing+=result.missing();
            functions++;
        }
        System.out.printf("PASS %d functions / %d instructions / %d asm retained / %d ifs / %d loops / %d xrefs%n",
            functions,total,missing,ifs,loops,data.count);
    }
    static void exercise(Studio ui,Path folder,String theme) {
        if (!sample(ui.image)) return;
        expect(ui.tabs.getSelectedComponent()==ui.graph.view,"Expected graph on open");
        ui.chrome.toggle();
        expect(ui.tabs.getSelectedComponent()==ui.inspector.view,"Space toggle");
        ui.go(ui.data.symbols.main);
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        expect(ui.pseudo.code.getText().contains("rust_lang_start(&rust_main,") &&
            ui.pseudo.code.getText().contains("&rust_main"),"Wrapper C missing");
        DesktopTest.capture(ui,folder.resolve(theme+"-main.png"));
        ui.refs.follow(true);
        expect(ui.current.rows().get(ui.inspector.asm.getSelectedRow()).rva()==0x1b06a,"Wrong XREF destination");
        ui.go(ui.data.symbols.rust);
        ui.chrome.toggle();
        DesktopTest.capture(ui,folder.resolve(theme+"-graph.png"));
        CameraChecks.run(ui,folder.resolve(theme+"-overview.png"));
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        expect(ui.pseudo.code.getText().contains("rust_main("),"C not refreshed");
        DesktopTest.capture(ui,folder.resolve(theme+"-pseudo.png"));
        ui.rename("test_alias");
        expect(ui.pseudo.code.getText().contains("test_alias("),"Rename not applied");
        ui.rename("");
        ui.go(0x1090);
        ui.tabs.setSelectedComponent(ui.graph.view);
        DesktopTest.capture(ui,folder.resolve(theme+"-branch.png"));
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        ui.pseudo.openCurrent();
        expect(ui.current.range().start()==0x1090 && ui.tabs.getSelectedComponent()==ui.inspector.view,"C to code");
        ui.install(fixture("0f09c3"));
        ui.tabs.setSelectedComponent(ui.pseudo.view);
        ui.pseudo.nextRaw.doClick(0);
        expect(ui.pseudo.code.getSelectedText().contains("__asm"),"F8 selection");
        ui.install(new Analysis(Image.example()));
        expect(ui.refs.incoming.getRowCount()==0,"Stale references");
        System.out.println("PASS "+theme+" XREF, Graph, C, rename and F8");
    }
}
