package dev.upgradelens.client;

import java.time.LocalDate;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Normalized representation of a single {@code endoflife.date} release cycle.
 *
 * @param cycle normalized cycle string (e.g. {@code "2.7"}, {@code "17"})
 * @param releaseDate optional GA release date
 * @param eol {@code eol} / {@code eolFrom} modeled safely as date, boolean, or unknown
 * @param support {@code support} / {@code eoasFrom} modeled safely as date, boolean, or unknown
 * @param lts {@code lts} / {@code ltsFrom} modeled safely as date, boolean, or unknown
 * @param isEolFlag optional explicit v1 {@code isEol} boolean
 * @param isLtsFlag optional explicit v1 {@code isLts} boolean
 * @param isMaintained optional explicit v1 {@code isMaintained} boolean
 * @param latestVersion latest patch version within this cycle, if reported
 */
public record EolRelease(
        String cycle,
        LocalDate releaseDate,
        DateOrBoolean eol,
        DateOrBoolean support,
        DateOrBoolean lts,
        Boolean isEolFlag,
        Boolean isLtsFlag,
        Boolean isMaintained,
        String latestVersion) {

    private static final Pattern PRE_RELEASE_PATTERN =
            Pattern.compile(".*(?:[-.](?:m|rc|alpha|beta)\\d*|[-.]snapshot).*", Pattern.CASE_INSENSITIVE);

    public EolRelease {
        eol = eol != null ? eol : DateOrBoolean.unknown();
        support = support != null ? support : DateOrBoolean.unknown();
        lts = lts != null ? lts : DateOrBoolean.unknown();
    }

    /**
     * Evaluates whether this release cycle is past EOL on {@code today}.
     * Returns {@code null} when neither an EOL date nor boolean status is known.
     */
    public Boolean isEol(LocalDate today) {
        if (eol.isDate()) {
            return !eol.date().isAfter(today);
        }
        if (eol.isBoolean()) {
            return eol.flag();
        }
        return isEolFlag;
    }

    public LocalDate eolDate() {
        return eol.date();
    }

    public Boolean isLts() {
        if (lts.isDate()) {
            return Boolean.TRUE;
        }
        if (lts.isBoolean()) {
            return lts.flag();
        }
        return isLtsFlag;
    }

    public boolean isPreRelease() {
        return matchesPreRelease(latestVersion) || matchesPreRelease(cycle);
    }

    private static boolean matchesPreRelease(String value) {
        return value != null && PRE_RELEASE_PATTERN.matcher(value.toLowerCase(Locale.ROOT)).matches();
    }
}
