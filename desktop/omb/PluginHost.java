package omb;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/**
 * External script plugin host (.omb scripts in `~/.ohmybinary/plugins` or `./plugins`).
 * Allows power users to drop reusable automation passes (FLIRT importers, deobfuscators, annotators)
 * that automatically appear in the Plugins menu and execute via the Script engine.
 */
final class PluginHost {
    record Plugin(String name, String description, Path file) {}

    private PluginHost() {}

    static List<Path> pluginDirs() {
        List<Path> dirs = new ArrayList<>();
        dirs.add(Path.of(System.getProperty("user.home"), ".ohmybinary", "plugins"));
        dirs.add(Path.of("plugins"));
        return dirs;
    }

    static List<Plugin> discover() {
        List<Plugin> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Path dir : pluginDirs()) {
            if (!Files.isDirectory(dir)) continue;
            try (var stream = Files.list(dir)) {
                stream.filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".omb"))
                    .sorted()
                    .forEach(p -> {
                        String fname = p.getFileName().toString();
                        String name = fname.substring(0, fname.length() - 4);
                        if (!seen.add(name)) return;
                        String desc = I18n.t("외부 .omb 플러그인", "External .omb plugin");
                        try {
                            for (String line : Files.readAllLines(p)) {
                                String t = line.trim();
                                if (t.startsWith("# ")) { desc = t.substring(2).trim(); break; }
                                if (!t.isEmpty() && !t.startsWith("#")) break;
                            }
                        } catch (IOException ignored) {}
                        out.add(new Plugin(name, desc, p));
                    });
            } catch (IOException ignored) {}
        }
        return List.copyOf(out);
    }

    static String run(Plugin plugin, Studio ui) throws IOException {
        List<String> lines = Files.readAllLines(plugin.file());
        var sb = new StringBuilder();
        sb.append("=== Plugin: ").append(plugin.name()).append(" ===\n");
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue;
            sb.append("> ").append(line).append('\n');
            sb.append(ui.scriptPane.executeLine(line));
        }
        return sb.toString();
    }

    static Path createSamplePlugin() throws IOException {
        Path dir = pluginDirs().getFirst();
        Files.createDirectories(dir);
        Path sample = dir.resolve("quick_triage.omb");
        if (Files.notExists(sample)) {
            Files.writeString(sample, """
                # Quick triage: PE info + FLIRT matches + FindCrypt/Obfuscation scan
                info
                flirt
                triage
                """);
        }
        return sample;
    }
}
