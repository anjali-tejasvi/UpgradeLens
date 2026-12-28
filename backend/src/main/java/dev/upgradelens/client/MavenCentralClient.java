package dev.upgradelens.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import dev.upgradelens.config.MavenCentralProperties;
import dev.upgradelens.parser.HardenedXmlParser;
import dev.upgradelens.parser.InvalidXmlException;
import dev.upgradelens.service.FixedVersionSelector;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Bounded, cached client for Maven Central {@code maven-metadata.xml} lookups.
 * Never throws upstream HTTP, timeout, size-limit, or XML parsing failures to callers;
 * failures and invalid coordinates return empty results with descriptive warnings.
 */
@Component
public class MavenCentralClient {

    private static final int READ_BUFFER_SIZE = 8192;

    private final MavenCentralProperties properties;
    private final RestClient restClient;
    private final HardenedXmlParser xmlParser;
    private final BoundedTtlCache<String, MavenCentralMetadataResult> cache;

    public MavenCentralClient(
            MavenCentralProperties properties,
            @Qualifier("mavenCentralRestClient") RestClient restClient,
            HardenedXmlParser xmlParser,
            Clock clock) {
        this.properties = properties;
        this.restClient = restClient;
        this.xmlParser = xmlParser;
        this.cache = new BoundedTtlCache<>(properties.maxCacheEntries(), properties.cacheTtl(), clock);
    }

    public MavenCentralMetadataResult lookup(String groupId, String artifactId) {
        String label = safeLabel(groupId) + ":" + safeLabel(artifactId);
        if (!isValidGroupId(groupId) || !OsvClient.isValidCoordinate(artifactId)) {
            return MavenCentralMetadataResult.skipped(
                    label, "Skipped Maven Central lookup for '" + label + "': invalid Maven coordinates.");
        }

        String coordinate = groupId + ":" + artifactId;
        Optional<MavenCentralMetadataResult> cached = cache.get(coordinate);
        if (cached.isPresent()) {
            return cached.get();
        }

        URI metadataUri = buildMetadataUri(groupId, artifactId);
        MavenCentralMetadataResult result = fetchAndParse(coordinate, metadataUri);
        if (result.status() == MavenCentralLookupStatus.FOUND) {
            cache.put(coordinate, result);
        }
        return result;
    }

    public void clearCache() {
        cache.clear();
    }

    private MavenCentralMetadataResult fetchAndParse(String coordinate, URI metadataUri) {
        try {
            return restClient.get()
                    .uri(metadataUri)
                    .exchange((request, response) -> handleResponse(coordinate, response));
        } catch (RestClientResponseException e) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate,
                    "Maven Central returned HTTP " + e.getStatusCode().value() + " for '" + coordinate + "'.");
        } catch (ResourceAccessException e) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate, "Maven Central is unreachable or timed out for '" + coordinate + "'.");
        } catch (RestClientException e) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate, "Maven Central lookup failed for '" + coordinate + "'.");
        }
    }

    private MavenCentralMetadataResult handleResponse(
            String coordinate, RestClient.RequestHeadersSpec.ConvertibleClientHttpResponse response) {
        try {
            HttpStatusCode status = response.getStatusCode();
            if (!status.is2xxSuccessful()) {
                return MavenCentralMetadataResult.unavailable(
                        coordinate,
                        "Maven Central returned HTTP " + status.value() + " for '" + coordinate + "'.");
            }

            long contentLength = response.getHeaders().getContentLength();
            if (contentLength > properties.maxResponseBytes()) {
                return MavenCentralMetadataResult.unavailable(
                        coordinate,
                        "Maven Central metadata response exceeded " + properties.maxResponseBytes()
                                + " bytes for '" + coordinate + "'.");
            }

            byte[] bodyBytes = readBoundedBytes(response.getBody(), properties.maxResponseBytes());
            if (bodyBytes == null) {
                return MavenCentralMetadataResult.unavailable(
                        coordinate,
                        "Maven Central metadata response exceeded " + properties.maxResponseBytes()
                                + " bytes for '" + coordinate + "'.");
            }

            String xml = new String(bodyBytes, StandardCharsets.UTF_8);
            return parseMetadataXml(coordinate, xml);
        } catch (IOException e) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate, "Failed to read Maven Central response for '" + coordinate + "'.");
        }
    }

    private MavenCentralMetadataResult parseMetadataXml(String coordinate, String xml) {
        Document document;
        try {
            document = xmlParser.parse(xml);
        } catch (InvalidXmlException e) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate,
                    "Maven Central returned invalid metadata XML for '" + coordinate + "': " + e.getMessage());
        }

        Element root = document.getDocumentElement();
        if (root == null || !"metadata".equals(localName(root))) {
            return MavenCentralMetadataResult.unavailable(
                    coordinate,
                    "Maven Central returned invalid metadata XML for '" + coordinate
                            + "': root element is not <metadata>.");
        }

        Set<String> deduplicatedStable = new LinkedHashSet<>();
        Element versioning = findFirstDirectChild(root, "versioning");
        if (versioning != null) {
            Element versions = findFirstDirectChild(versioning, "versions");
            if (versions != null) {
                NodeList children = versions.getChildNodes();
                for (int i = 0; i < children.getLength(); i++) {
                    Node node = children.item(i);
                    if (node.getNodeType() == Node.ELEMENT_NODE && "version".equals(localName(node))) {
                        String raw = node.getTextContent();
                        if (raw == null) {
                            continue;
                        }
                        String trimmed = raw.trim();
                        if (!FixedVersionSelector.isConcreteVersion(trimmed)
                                || FixedVersionSelector.isPreRelease(trimmed)) {
                            continue;
                        }
                        deduplicatedStable.add(trimmed);
                    }
                }
            }
        }

        List<String> sortedStable = deduplicatedStable.stream()
                .sorted(Comparator.comparing(ComparableVersion::new).thenComparing(Comparator.naturalOrder()))
                .toList();
        String latestStable = sortedStable.isEmpty() ? null : sortedStable.get(sortedStable.size() - 1);
        return MavenCentralMetadataResult.found(coordinate, latestStable, sortedStable);
    }

    private URI buildMetadataUri(String groupId, String artifactId) {
        String encodedGroupPath = Arrays.stream(groupId.split("\\."))
                .map(segment -> UriUtils.encodePathSegment(segment, StandardCharsets.UTF_8))
                .collect(Collectors.joining("/"));
        String encodedArtifact = UriUtils.encodePathSegment(artifactId, StandardCharsets.UTF_8);
        return URI.create(properties.baseUrl() + "/" + encodedGroupPath + "/" + encodedArtifact + "/maven-metadata.xml");
    }

    private static boolean isValidGroupId(String groupId) {
        if (!OsvClient.isValidCoordinate(groupId)) {
            return false;
        }
        return !groupId.startsWith(".") && !groupId.endsWith(".");
    }

    private static byte[] readBoundedBytes(InputStream inputStream, int maxBytes) throws IOException {
        if (inputStream == null) {
            return new byte[0];
        }
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[READ_BUFFER_SIZE];
        int totalRead = 0;
        int read;
        while ((read = inputStream.read(buffer)) != -1) {
            totalRead += read;
            if (totalRead > maxBytes) {
                return null;
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static Element findFirstDirectChild(Element parent, String expectedLocalName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE && expectedLocalName.equals(localName(node))) {
                return (Element) node;
            }
        }
        return null;
    }

    private static String localName(Node node) {
        return node.getLocalName() != null ? node.getLocalName() : node.getNodeName();
    }

    private static String safeLabel(String value) {
        return value == null ? "<missing>" : value;
    }
}
