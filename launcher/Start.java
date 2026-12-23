import ghidra.GhidraClassLoader;
import ghidra.GhidraLaunchable;
import ghidra.GhidraLauncher;

public final class Start {
    public static void main(String[] args) throws Exception {
        var layout = GhidraLauncher.initializeGhidraEnvironment();
        var loader = (GhidraClassLoader) ClassLoader.getSystemClassLoader();
        loader.addPath(System.getProperty("omb.jar"));
        loader.addPath(System.getProperty("omb.bridge"));
        var type = loader.loadClass("omb.CrossCheck").asSubclass(GhidraLaunchable.class);
        type.getConstructor().newInstance().launch(layout, args);
    }
}
