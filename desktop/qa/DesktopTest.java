package omb;

import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;

public final class DesktopTest {
    private DesktopTest() {}
    private static void check(boolean result,String why) {
        if (!result) throw new AssertionError(why);
    }
    public static void main(String[] args) throws Exception {
        Path file=Path.of(args[0]), output=Files.createDirectories(Path.of(args[1]));
        Image image=Image.open(file);
        var functions=image.ranges().stream().filter(r -> r.origin()==Image.Origin.UNWIND).toList();
        int lines=0,invalid=0, supported=0, translated=0;
        for (var f : functions) {
            var decoded=Listing.decode(image,f);
            long position=f.start();
            for (var line : decoded.rows()) {
                check(line.rva()==position,"Non-contiguous listing");
                if (!Reading.effect(image,line).startsWith("asm {")) translated++;
                position+=(line.bytes().length()+1)/3;
            }
            check(position==f.end(),"Decoded bytes crossed a boundary");
            lines+=decoded.rows().size();
            invalid+=decoded.invalid();
            try {
                Decoder.decode(Arch.AMD64,Arrays.copyOfRange(image.data(),f.offset(),f.offset()+f.size()),false);
                supported++;
            } catch (IllegalArgumentException unsupported) {
                check(unsupported.getMessage()!=null,"Missing unsupported reason");
            }
        }
        if (image.hash().equals("bf75e81f84e395dc9618600c5d9639aedd65d962e561708aa420582b79399993")) {
            check(functions.size()==467,"Exception directory count disagrees with llvm-readobj");
            check(functions.stream().mapToInt(Image.Range::size).sum()==106659,"Incorrect code coverage");
            check(image.at(0x1b0e0).offset()==0x1a4e0 && image.entry()==0x1b0e0,"Entry RVA to file offset");
        }
        System.out.printf("PASS static: %d ranges, %d rows, %d invalid rows, %d C candidates%n",
            functions.size(),lines,invalid,supported);
        System.out.println("PASS instruction effects: "+translated+"; assembly fallback: "+(lines-translated));
        for (int n : new int[]{0,63,64,265,512,image.data().length/2}) {
            try {
                Image.parse("truncated", Arrays.copyOf(image.data(),n));
                throw new AssertionError("Accepted truncated PE: "+n);
            } catch (IOException expected) {
                check(!expected.getMessage().isEmpty(),"No diagnostic");
            }
        }
        System.out.println("PASS truncated files");
        diffTest();
        Analysis data=new Analysis(image);
        GraphChecks.verify(data);
        FeatureChecks.verify(data);
        CompatibilityChecks.verify(data);
        ProFeatureChecks.verify(data);
        V2FeatureChecks.main(new String[0]);
        V21FeatureChecks.main(new String[0]);
        V30FeatureChecks.main(new String[0]);
        for (boolean dark : new boolean[]{true,false})
            SwingUtilities.invokeAndWait(() -> exercise(data,output,dark));
        check(Arrays.equals(Files.readAllBytes(file),image.data()),"Sample changed");
        System.out.println("PASS desktop interactions and input integrity");
    }
    private static Listing branch(long address, long jump, String operand) {
        var range=new Image.Range(address,0,18,Image.Origin.UNWIND);
        return new Listing(range,List.of(new Listing.Line(address,"eb 03","jmp","0x"+Long.toHexString(jump),1,jump),
            new Listing.Line(address+5,"","add",operand,0,-1)),0);
    }
    private static void diffTest() {
        var a=branch(100,105,"eax, 7");
        var b=branch(200,205,"eax, 7");
        var norm=Comparison.between(a,b,true);
        check(norm.edits()==0 && norm.relocated()==1,"Did not recognize relocated branch");
        check(Comparison.between(a,b,false).edits()==2,"Exact mode lost addresses");
        check(Comparison.between(a,branch(200,205,"eax, 9"),true).edits()==2,"Dropped changed constant");
        check(Comparison.between(branch(100,400,"eax, 7"),branch(200,500,"eax, 7"),true).edits()==2,
            "Dropped changed external target");
        System.out.println("PASS address normalization and differing constants");
    }
    private static void exercise(Analysis data,Path folder,boolean dark) {
        Image image=data.image;
        Style.setup(dark);
        var ui=new Studio();
        String theme=dark ? "dark" : "light";
        try {
            ui.frame.setSize(dark?1400:1090,dark?820:665);
            ui.frame.setLocation(-5000,0);
            ui.frame.setVisible(true);
            ui.install(data);
            check(ui.current.range().contains(image.entry()),"Initial selection");
            capture(ui,folder.resolve(theme+"-entry.png"));
            GraphChecks.exercise(ui,folder,theme);
            ui.install(data);
            FeatureChecks.exerciseUi(ui,folder,theme);
            try { CompatibilityChecks.exerciseUi(ui,folder,theme); }
            catch (Exception ex) { throw new AssertionError(ex); }
            ProFeatureChecks.exerciseUi(ui,folder,theme);
            ui.gaps.doClick(0);
            check(ui.shown.size()==image.ranges().size(),"Gap filter");
            ui.gaps.doClick(0);
            int index=0;
            for (int i=0;i<ui.shown.size();i++) {
                if (ui.shown.get(i).size()>=220) { index=i; break; }
            }
            Style.focus(ui.ranges,index);
            ui.tabs.setSelectedComponent(ui.inspector.view);
            check(ui.inspector.asm.getRowCount()==ui.current.rows().size(),"Stale listing");
            var line=ui.current.rows().get(0);
            ui.inspector.find.setText(line.op());
            check(ui.inspector.asm.getSelectedRow()==0,"Find first matching mnemonic");
            ui.inspector.find.setText("");
            capture(ui,folder.resolve(theme+"-listing.png"));
            ui.tabs.setSelectedIndex(2);
            check(!ui.recovery.result.getText().isBlank(),"Missing recovery hint");
            capture(ui,folder.resolve(theme+"-flow.png"));
            if (ui.recovery.state.getToolTipText()!=null) {
                var result=ui.recovery.result;
                check(result.getLineCount()==ui.current.rows().size()+1,"Missing instruction effect");
                int y=result.getInsets().top+result.getFontMetrics(result.getFont()).getHeight()+1;
                result.dispatchEvent(new java.awt.event.MouseEvent(result,java.awt.event.MouseEvent.MOUSE_CLICKED,
                    System.currentTimeMillis(),0,20,y,2,false));
                check(ui.tabs.getSelectedIndex()==0 && ui.inspector.asm.getSelectedRow()==1,"Pseudocode back link");
            }
            var baseline=ui.current;
            ui.pin.doClick(0);
            Style.focus(ui.ranges,(index+1)%ui.shown.size());
            check(ui.pinned==baseline && ui.diff.grid.getRowCount()>0,"Pinned selection changed");
            ui.diff.changed.doClick(0);
            capture(ui,folder.resolve(theme+"-diff.png"));
            ui.back.doClick(0);
            check(ui.current.range().equals(baseline.range()),"Back navigation failed");
            ui.filter.setText(Long.toHexString(image.base()+image.entry()));
            ui.filter.postActionEvent();
            check(ui.current.range().contains(image.entry()),"VA navigation failed");
            ui.install(Image.example());
            check(ui.pinned==null && !ui.back.isEnabled(),"Previous file retained");
            check(ui.recovery.result.getText().contains("x ^ y") &&
                ui.recovery.before.getText().length()>ui.recovery.after.getText().length(),"XOR recovery missing");
            capture(ui,folder.resolve(theme+"-xor.png"));
        } finally { ui.frame.dispose(); }
    }
    static void capture(Studio ui,Path file) {
        ui.frame.validate();
        var panel=ui.frame.getContentPane();
        var pic=new BufferedImage(panel.getWidth(),panel.getHeight(),BufferedImage.TYPE_INT_RGB);
        var g=pic.createGraphics();
        try {
            panel.paint(g);
            ImageIO.write(pic,"png",file.toFile());
        } catch (IOException ex) {throw new AssertionError(ex);}
        finally { g.dispose(); }
    }
}
