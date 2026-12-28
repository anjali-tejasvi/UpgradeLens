package dev.upgradelens.client;

import java.util.List;

/**
 * Result of looking up {@code maven-metadata.xml} for a single Maven coordinate.
 *
 * @param coordinate          {@code groupId:artifactId}
 * @param status              lookup status ({@link MavenCentralLookupStatus#FOUND}, {@link MavenCentralLookupStatus#SKIPPED}, or {@link MavenCentralLookupStatus#UNAVAILABLE})
 * @param latestStableVersion highest stable version sorted by Maven {@code ComparableVersion}, or {@code null} if none
 * @param stableVersions      deduplicated stable versions sorted ascending by Maven {@code ComparableVersion}
 * @param warning             human-readable warning when the lookup was skipped or failed, otherwise {@code null}
 */
public record MavenCentralMetadataResult(
        String coordinate,
        MavenCentralLookupStatus status,
        String latestStableVersion,
        List<String> stableVersions,
        String warning) {

    public MavenCentralMetadataResult {
        stableVersions = stableVersions == null ? List.of() : List.copyOf(stableVersions);
    }

    public static MavenCentralMetadataResult found(
            String coordinate, String latestStableVersion, List<String> stableVersions) {
        return new MavenCentralMetadataResult(
                coordinate, MavenCentralLookupStatus.FOUND, latestStableVersion, stableVersions, null);
    }

    public static MavenCentralMetadataResult skipped(String coordinate, String warning) {
        return new MavenCentralMetadataResult(
                coordinate, MavenCentralLookupStatus.SKIPPED, null, List.of(), warning);
    }

    public static MavenCentralMetadataResult unavailable(String coordinate, String warning) {
        return new MavenCentralMetadataResult(
                coordinate, MavenCentralLookupStatus.UNAVAILABLE, null, List.of(), warning);
    }
}
