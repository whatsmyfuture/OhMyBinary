package omb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class Catalog {
    record Entry(long address,String kind,String value,List<Long> uses) {}
    private final NavigableMap<Long,List<Long>> links=new TreeMap<>();
    final Map<Long,String> useText=new java.util.concurrent.ConcurrentHashMap<>();
    final List<Entry> strings=Collections.synchronizedList(new ArrayList<>()),imports=Collections.synchronizedList(new ArrayList<>());
    volatile boolean limited;

    void observe(Listing.Line line,Symbols names) {
        long target=line.relative();
        if (target==-1 && line.call()) target=names.importSlot(line);
        observe(target,line.rva(),line.asm());
    }
    void observe(long target,long rva,String asm) {
        if (target<0) return;
        if (useText.size()>=250000) {limited=true;return;}
        links.computeIfAbsent(target,ignored->new ArrayList<>()).add(rva);
        useText.put(rva,asm);
    }
    void finish(Image image,PeNames names) {
        List<Entry> builtImports = new ArrayList<>();
        names.imports.forEach((a,s)->builtImports.add(new Entry(a,names.modules.getOrDefault(a,"IAT"),s,
            links.getOrDefault(a,List.of()))));
        List<Entry> builtStrings = new ArrayList<>();
        byte[] bytes=image.data();
        if (bytes.length>=16 && !image.ranges().isEmpty() && image.ranges().getFirst().origin()!=Image.Origin.EXAMPLE) {
            int remaining=32*1024*1024;
            for (var sec : image.sections()) {
                if (image.format() != Image.Format.RAW && (sec.executable() || !sec.readable())) continue;
                int offset = sec.rawOffset(), size = Math.min(sec.rawSize(), Math.max(0, bytes.length - offset));
                if (size<=0) continue;
                int length=Math.min(size,remaining);
                if (length<size) limited=true;
                remaining-=length;
                for (int stride:new int[]{1,2}) scan(bytes,new Span(offset,offset+length,sec.rva()),stride,builtStrings);
                if (remaining==0) break;
            }
        }
        Comparator<Entry> order=Comparator.comparingInt((Entry e)->e.uses.size()).reversed()
            .thenComparingLong(Entry::address);
        builtStrings.sort(order);
        builtImports.sort(order);
        synchronized (strings) { strings.clear(); strings.addAll(builtStrings); }
        synchronized (imports) { imports.clear(); imports.addAll(builtImports); }
        links.clear();
    }
    private record Span(int offset,int end,long rva) {}
    private void scan(byte[] bytes,Span section,int stride,List<Entry> targetList) {
        int p=section.offset;
        while (p<section.end) {
            if (targetList.size()>=50000) {limited=true;return;}
            int start=p;
            while (p+stride<=section.end && bytes[p]>=32 && bytes[p]<127 &&
                    (stride==1 || bytes[p+1]==0)) p+=stride;
            if (p==start) { p++;continue; }
            int length=p-start;
            if (length<4*stride) continue;
            long rva=section.rva+start-section.offset;
            String value=new String(bytes,start,Math.min(512*stride,length),
                stride==1?StandardCharsets.US_ASCII:StandardCharsets.UTF_16LE);
            if (value.isBlank()) continue;
            if (length>512*stride) value+="…";
            List<Long> uses=new ArrayList<>();
            for (var e:links.subMap(rva,true,rva+length,false).entrySet())
                if ((e.getKey()-rva)%stride==0) uses.addAll(e.getValue());
            targetList.add(new Entry(rva,stride==1?"ASCII":"UTF-16LE",value,List.copyOf(uses)));
        }
    }
}
