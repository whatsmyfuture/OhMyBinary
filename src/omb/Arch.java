package omb;

enum Arch {
    AMD64("x86_64", 0x8664), ARM64("aarch64", 0xaa64);
    final String triple;
    final int machine;

    Arch(String cpu, int machine) {
        this.triple = cpu + "-pc-windows-msvc";
        this.machine = machine;
    }
}
