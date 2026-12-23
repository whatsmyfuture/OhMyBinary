package omb;

import java.util.prefs.Preferences;

/**
 * Lightweight EN / KO UI Internationalization manager.
 * Defaults to English for global releases (override with `-Domb.lang=ko` or View -> Language),
 * persisted in user preferences and switchable live from the View menu.
 */
final class I18n {
    private static final String PREF_KEY = "omb.lang";
    private static boolean english = initDefault();

    private I18n() {}

    private static boolean initDefault() {
        String prop = System.getProperty("omb.lang");
        if (prop != null && !prop.isBlank()) return !prop.equalsIgnoreCase("ko");
        try {
            String saved = Preferences.userNodeForPackage(I18n.class).get(PREF_KEY, "");
            if ("en".equalsIgnoreCase(saved)) return true;
            if ("ko".equalsIgnoreCase(saved)) return false;
        } catch (SecurityException ignored) {}
        return true;
    }

    static boolean isEnglish() { return english; }

    static void setEnglish(boolean en) {
        english = en;
        try {
            Preferences.userNodeForPackage(I18n.class).put(PREF_KEY, en ? "en" : "ko");
        } catch (SecurityException ignored) {}
    }

    /** Pick localized UI string (`ko` when Korean, `en` when English). */
    static String t(String ko, String en) {
        return english ? en : ko;
    }
}
