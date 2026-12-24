package org.armport.start;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Finds the translation that suits a phone. */
final class Languages {
    /** For readers of each first language, the ones they most likely read as well. */
    private static final String[] RELATED = {
        "uk be kk ky uz tg hy tk mo tt ba cv ce os ab sah udm kv ka mn : ru", "az : ru tr", "crh gag : tr ru", "ku : tr ar",
        "ca gl eu ast oc an qu gn ay : es", "ms jv su min ban ace : id", "ckb ur ps : ar", "lo : th", "yue wuu nan : zh",
        "mwl : pt", "br co wo ln lb : fr", "gsw nds lb fy : de", "sc scn fur vec : it", "nn nb no : nb no nn da", "da : nb no",
        "sk : cs", "cs : sk", "bs hr sr sh mk : sr hr bs", "tl ceb : fil", "fil : tl"};
    /** For other languages, what most people read in the phone's region. */
    private static final String[] REGIONS = {
        "RU BY KZ KG UZ TJ TM AM AZ MD UA : ru", "ES MX AR BO CL CO CR CU DO EC GT HN NI PA PE PR PY SV UY VE GQ : es",
        "BR PT AO MZ CV GW ST TL : pt", "AE BH DJ DZ EG IQ JO KW LB LY MA MR OM PS QA SA SD SY TN YE : ar",
        "CN TW HK MO : zh", "ID : id", "TR : tr", "TH : th", "FR : fr", "DE AT LI : de", "IT SM : it", "JP : ja", "KR : ko", "VN : vi", "PL : pl"};

    private Languages() {}

    /** The index in available, or -1 to keep the game's own language. Languages the user
        listed come first, then related ones, then the region's. English stops the
        search, since a game that has no English translation is in English most often. */
    static int closest(List<Locale> phone, List<Locale> available) {
        for (Locale locale : phone) {
            int same = same(locale, available);
            if (same >= 0) return same;
            if (locale.getLanguage().equals("en")) break;
        }
        for (Locale locale : phone) {
            if (locale.getLanguage().equals("en")) return -1;
            for (String[] table : new String[][] {RELATED, REGIONS})
                for (String row : table) {
                    String[] sides = row.split(" : ");
                    String key = table == RELATED ? code(locale.getLanguage()) : locale.getCountry();
                    if (!Arrays.asList(sides[0].split(" ")).contains(key)) continue;
                    for (String language : sides[1].split(" ")) {
                        int found = same(new Locale(language, locale.getCountry()), available);
                        if (found >= 0) return found;
                    }
                }
        }
        return -1;
    }

    /** The translation in the same language, preferably for the same script and region. */
    private static int same(Locale locale, List<Locale> available) {
        int best = -1, closeness = -1;
        for (int i = 0; i < available.size(); i++) {
            Locale other = available.get(i);
            if (other.getLanguage().isEmpty() || !code(other.getLanguage()).equals(code(locale.getLanguage()))) continue;
            int close = (script(other).equals(script(locale)) ? 2 : 0) + (other.getCountry().equals(locale.getCountry()) ? 1 : 0);
            if (close > closeness) {
                closeness = close;
                best = i;
            }
        }
        return best;
    }

    /** One code for a language that Android has had two for. */
    private static String code(String language) {
        switch (language) {
            case "in": return "id";
            case "iw": return "he";
            case "ji": return "yi";
            default: return language;
        }
    }

    /** Chinese phones may only name the region. */
    private static String script(Locale locale) {
        if (!locale.getScript().isEmpty() || !locale.getLanguage().equals("zh")) return locale.getScript();
        return Arrays.asList("TW", "HK", "MO").contains(locale.getCountry()) ? "Hant" : "Hans";
    }
}
