package omb;

import java.util.ArrayList;
import java.util.List;

/** A presentation diff, not a claim that two functions are equivalent. */
record Comparison(List<Pair> rows, int edits, int relocated, boolean aligned) {
    record Pair(Listing.Line a, Listing.Line b, String mark) {}

    static String key(Listing.Line line, Image.Range region, boolean normalize) {
        if (!normalize || line.target() == -1) return line.asm();
        long addr = line.target();
        return line.op() + (region.contains(addr) ? " local+" + (addr-region.start()) : " rva:" + addr);
    }

    static Comparison between(Listing left, Listing right, boolean normalize) {
        var a = left.rows();
        var b = right.rows();
        String[] x = a.stream().map(l -> key(l,left.range(),normalize)).toArray(String[]::new);
        String[] y = b.stream().map(l -> key(l,right.range(),normalize)).toArray(String[]::new);
        int width = y.length + 1;
        long cells = (long)(x.length+1)*width;
        int[] lengths = cells <= 4_000_000 ? new int[(int)cells] : null;
        if (lengths != null) {
            for (int i=x.length-1; i>=0; i--) {
                for (int j=y.length-1; j>=0; j--) {
                    int p = i*width+j;
                    lengths[p] = x[i].equals(y[j]) ? lengths[p+width+1]+1 :
                        Math.max(lengths[p+1], lengths[p+width]);
                }
            }
        }
        List<Pair> rows = new ArrayList<>();
        int edits=0, relocated=0;
        for (int i=0, j=0; i<x.length || j<y.length;) {
            if (i<x.length && j<y.length && x[i].equals(y[j])) {
                boolean moved = !a.get(i).asm().equals(b.get(j).asm());
                if (moved) relocated++;
                rows.add(new Pair(a.get(i++),b.get(j++),moved ? "~" : "="));
            } else if (lengths == null && i<x.length && j<y.length) {
                rows.add(new Pair(a.get(i++),b.get(j++),"!"));
                edits++;
            } else if (j==y.length || (i<x.length && lengths != null &&
                    lengths[(i+1)*width+j] >= lengths[i*width+j+1])) {
                rows.add(new Pair(a.get(i++),null,"-"));
                edits++;
            } else {
                rows.add(new Pair(null,b.get(j++),"+"));
                edits++;
            }
        }
        return new Comparison(List.copyOf(rows),edits,relocated,lengths != null);
    }
}
