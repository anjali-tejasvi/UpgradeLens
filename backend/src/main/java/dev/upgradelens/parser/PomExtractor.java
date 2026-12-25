package dev.upgradelens.parser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.upgradelens.model.VersionSource;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Extracts Java version, Spring Boot parent version, and dependencies from a Maven {@code pom.xml}
 * using direct XML paths only (ignoring {@code <profiles>} and {@code <build><plugins>}).
 */
@Component
public class PomExtractor {

    private static final String SPRING_BOOT_GROUP_ID = "org.springframework.boot";
    private static final String SPRING_BOOT_PARENT_ARTIFACT_ID = "spring-boot-starter-parent";
    private static final String SPRING_BOOT_STARTER_PREFIX = "spring-boot-starter";
    private static final String DEFAULT_SCOPE = "compile";

    private static final List<String> JAVA_VERSION_PROPERTIES = List.of(
            "java.version",
            "maven.compiler.release",
            "maven.compiler.target",
            "maven.compiler.source");

    private static final Pattern COORDINATE_PATTERN = Pattern.compile("^[A-Za-z0-9._-]+$");
    private static final Pattern LEGACY_JAVA_PATTERN = Pattern.compile("^1\\.(\\d+)(?:[._+-].*)?$");
    private static final Pattern MODERN_JAVA_PATTERN = Pattern.compile("^(\\d+)(?:[._+-].*)?$");
    private static final Pattern WHITESPACE_PATTERN = Pattern.compile(".*\\s+.*");

    private final HardenedXmlParser xmlParser;

    public PomExtractor(HardenedXmlParser xmlParser) {
        this.xmlParser = xmlParser;
    }

    public ParsedPom extract(String pomXml) {
        Document document = xmlParser.parse(pomXml);
        Element root = document.getDocumentElement();
        if (root == null || !"project".equals(localName(root))) {
            String rootName = root != null ? localName(root) : "none";
            throw new NotAPomException(
                    "XML root element must be <project>, found <" + rootName + ">. Please paste a Maven pom.xml.");
        }

        List<String> warnings = new ArrayList<>();

        Element parentEl = findFirstDirectChild(root, "parent");
        String parentGroupId = parentEl != null ? findFirstDirectChildText(parentEl, "groupId") : null;
        String parentArtifactId = parentEl != null ? findFirstDirectChildText(parentEl, "artifactId") : null;
        String parentVersion = parentEl != null ? findFirstDirectChildText(parentEl, "version") : null;

        String projectVersion = findFirstDirectChildText(root, "version");
        Map<String, String> properties = extractProperties(root);
        PropertyResolver resolver = new PropertyResolver(properties, projectVersion, parentVersion);

        String springBootVersion = extractSpringBootVersion(parentGroupId, parentArtifactId, parentVersion, resolver, warnings);
        String javaVersion = extractJavaVersion(properties, resolver, warnings);

        Map<String, String> managedVersions = extractDependencyManagement(root, resolver, warnings);
        List<ParsedDependency> dependencies = extractDependencies(root, managedVersions, springBootVersion, resolver, warnings);

        return new ParsedPom(
                javaVersion,
                springBootVersion,
                List.copyOf(dependencies),
                List.copyOf(warnings));
    }

    private Map<String, String> extractProperties(Element root) {
        Map<String, String> properties = new LinkedHashMap<>();
        Element propertiesEl = findFirstDirectChild(root, "properties");
        if (propertiesEl == null) {
            return properties;
        }
        for (Element child : directChildElements(propertiesEl)) {
            String name = localName(child);
            String value = trimToNull(child.getTextContent());
            if (name != null && value != null) {
                properties.put(name, value);
            }
        }
        return properties;
    }

    private String extractSpringBootVersion(
            String parentGroupId,
            String parentArtifactId,
            String parentVersion,
            PropertyResolver resolver,
            List<String> warnings) {
        if (!SPRING_BOOT_GROUP_ID.equals(parentGroupId)
                || !SPRING_BOOT_PARENT_ARTIFACT_ID.equals(parentArtifactId)) {
            return null;
        }
        if (parentVersion == null) {
            warnings.add("Spring Boot parent detected without a <version>.");
            return null;
        }

        String candidate = parentVersion;
        if (PropertyResolver.containsPlaceholder(parentVersion)) {
            PropertyResolver.ResolutionResult resolved = resolver.resolve(parentVersion);
            if (!resolved.resolved()) {
                for (String w : resolved.warnings()) {
                    warnings.add("Spring Boot parent version: " + w);
                }
                return null;
            }
            candidate = resolved.value();
        }

        String validationIssue = validateVersion(candidate);
        if (validationIssue != null) {
            warnings.add("Invalid Spring Boot parent version '" + candidate + "': " + validationIssue);
            return null;
        }
        return candidate;
    }

    private String extractJavaVersion(
            Map<String, String> properties,
            PropertyResolver resolver,
            List<String> warnings) {
        for (String propertyName : JAVA_VERSION_PROPERTIES) {
            String raw = properties.get(propertyName);
            if (raw == null) {
                continue;
            }
            PropertyResolver.ResolutionResult resolved = resolver.resolve(raw);
            if (!resolved.resolved()) {
                for (String w : resolved.warnings()) {
                    warnings.add("Property '" + propertyName + "': " + w);
                }
                continue;
            }
            String normalized = normalizeJavaVersion(resolved.value());
            if (normalized != null) {
                return normalized;
            }
            warnings.add("Could not normalize Java version '" + resolved.value()
                    + "' from property '" + propertyName + "'.");
        }
        return null;
    }

    static String normalizeJavaVersion(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        Matcher legacy = LEGACY_JAVA_PATTERN.matcher(trimmed);
        if (legacy.matches()) {
            return legacy.group(1);
        }
        Matcher modern = MODERN_JAVA_PATTERN.matcher(trimmed);
        if (modern.matches()) {
            return modern.group(1);
        }
        return null;
    }

    private Map<String, String> extractDependencyManagement(
            Element root,
            PropertyResolver resolver,
            List<String> warnings) {
        Map<String, String> managed = new LinkedHashMap<>();
        Element depMgmtEl = findFirstDirectChild(root, "dependencyManagement");
        if (depMgmtEl == null) {
            return managed;
        }
        Element depsEl = findFirstDirectChild(depMgmtEl, "dependencies");
        if (depsEl == null) {
            return managed;
        }

        for (Element depEl : directChildElements(depsEl, "dependency")) {
            String scope = normalizeScope(findFirstDirectChildText(depEl, "scope"));
            if ("import".equals(scope)) {
                continue;
            }
            String groupId = resolveCoordinate(findFirstDirectChildText(depEl, "groupId"), resolver);
            String artifactId = resolveCoordinate(findFirstDirectChildText(depEl, "artifactId"), resolver);
            String version = findFirstDirectChildText(depEl, "version");
            if (groupId == null || artifactId == null || version == null) {
                continue;
            }
            String coordKey = groupId + ":" + artifactId;
            if (managed.containsKey(coordKey)) {
                warnings.add("Duplicate dependencyManagement entry '" + coordKey + "'; keeping last declaration.");
                managed.remove(coordKey);
            }
            managed.put(coordKey, version);
        }
        return managed;
    }

    private List<ParsedDependency> extractDependencies(
            Element root,
            Map<String, String> managedVersions,
            String springBootVersion,
            PropertyResolver resolver,
            List<String> warnings) {
        Map<String, ParsedDependency> byCoordinate = new LinkedHashMap<>();
        Element depsEl = findFirstDirectChild(root, "dependencies");
        if (depsEl == null) {
            return List.of();
        }

        for (Element depEl : directChildElements(depsEl, "dependency")) {
            ParsedDependency dependency = parseDependency(depEl, managedVersions, springBootVersion, resolver, warnings);
            String coordKey = safeLabel(dependency.groupId()) + ":" + safeLabel(dependency.artifactId());
            if (byCoordinate.containsKey(coordKey)) {
                warnings.add("Duplicate dependency '" + coordKey + "'; keeping last declaration.");
                byCoordinate.remove(coordKey);
            }
            byCoordinate.put(coordKey, dependency);
        }

        return new ArrayList<>(byCoordinate.values());
    }

    private ParsedDependency parseDependency(
            Element depEl,
            Map<String, String> managedVersions,
            String springBootVersion,
            PropertyResolver resolver,
            List<String> warnings) {
        String rawGroupId = findFirstDirectChildText(depEl, "groupId");
        String rawArtifactId = findFirstDirectChildText(depEl, "artifactId");
        String rawVersion = findFirstDirectChildText(depEl, "version");
        String scope = normalizeScope(findFirstDirectChildText(depEl, "scope"));
        boolean optional = parseOptional(findFirstDirectChildText(depEl, "optional"));

        String groupId = resolveCoordinateWithWarning(rawGroupId, "groupId", rawArtifactId, resolver, warnings);
        String artifactId = resolveCoordinateWithWarning(rawArtifactId, "artifactId", rawGroupId, resolver, warnings);
        String label = safeLabel(groupId) + ":" + safeLabel(artifactId);

        boolean groupValid = isValidCoordinate(groupId);
        boolean artifactValid = isValidCoordinate(artifactId);
        boolean coordinatesValid = groupValid && artifactValid;
        if (!groupValid) {
            warnings.add("Invalid groupId '" + safeLabel(groupId) + "' for dependency '" + label
                    + "'; skipping external lookup.");
        }
        if (!artifactValid) {
            warnings.add("Invalid artifactId '" + safeLabel(artifactId) + "' for dependency '" + label
                    + "'; skipping external lookup.");
        }

        VersionResolution versionRes = resolveVersion(
                label, groupId, artifactId, rawVersion, managedVersions, springBootVersion, resolver, warnings);

        boolean safeForLookup = coordinatesValid && versionRes.resolved();
        return new ParsedDependency(
                groupId,
                artifactId,
                versionRes.version(),
                safeForLookup,
                versionRes.source(),
                scope,
                optional);
    }

    private VersionResolution resolveVersion(
            String label,
            String groupId,
            String artifactId,
            String rawVersion,
            Map<String, String> managedVersions,
            String springBootVersion,
            PropertyResolver resolver,
            List<String> warnings) {
        if (rawVersion != null) {
            return resolveDeclaredVersion(label, rawVersion, false, resolver, warnings);
        }

        String coordKey = safeLabel(groupId) + ":" + safeLabel(artifactId);
        String managedVersion = managedVersions.get(coordKey);
        if (managedVersion != null) {
            return resolveDeclaredVersion(label, managedVersion, true, resolver, warnings);
        }

        if (isSpringBootManagedArtifact(groupId, artifactId) && springBootVersion != null) {
            return new VersionResolution(springBootVersion, true, VersionSource.BOM_MANAGED);
        }

        warnings.add("Unresolved version for dependency '" + label + "'.");
        return new VersionResolution(null, false, VersionSource.UNRESOLVED);
    }

    private VersionResolution resolveDeclaredVersion(
            String label,
            String rawVersion,
            boolean fromDependencyManagement,
            PropertyResolver resolver,
            List<String> warnings) {
        if (!PropertyResolver.containsPlaceholder(rawVersion)) {
            VersionSource source = fromDependencyManagement
                    ? VersionSource.DEPENDENCY_MANAGEMENT
                    : VersionSource.EXPLICIT;
            String validationIssue = validateVersion(rawVersion);
            if (validationIssue != null) {
                warnings.add("Invalid version '" + rawVersion + "' for dependency '" + label + "': " + validationIssue);
                return new VersionResolution(rawVersion, false, source);
            }
            return new VersionResolution(rawVersion, true, source);
        }

        PropertyResolver.ResolutionResult resolved = resolver.resolve(rawVersion);
        if (!resolved.resolved()) {
            for (String w : resolved.warnings()) {
                warnings.add("Dependency '" + label + "': " + w);
            }
            return new VersionResolution(resolved.value(), false, VersionSource.UNRESOLVED);
        }

        VersionSource source = fromDependencyManagement
                ? VersionSource.DEPENDENCY_MANAGEMENT
                : VersionSource.PROPERTY;
        String validationIssue = validateVersion(resolved.value());
        if (validationIssue != null) {
            warnings.add("Invalid version '" + resolved.value() + "' for dependency '" + label + "': " + validationIssue);
            return new VersionResolution(resolved.value(), false, source);
        }
        return new VersionResolution(resolved.value(), true, source);
    }

    private String resolveCoordinate(String raw, PropertyResolver resolver) {
        if (raw == null) {
            return null;
        }
        if (!PropertyResolver.containsPlaceholder(raw)) {
            return raw;
        }
        PropertyResolver.ResolutionResult result = resolver.resolve(raw);
        return result.value();
    }

    private String resolveCoordinateWithWarning(
            String raw,
            String fieldName,
            String peerRaw,
            PropertyResolver resolver,
            List<String> warnings) {
        if (raw == null) {
            return null;
        }
        if (!PropertyResolver.containsPlaceholder(raw)) {
            return raw;
        }
        PropertyResolver.ResolutionResult result = resolver.resolve(raw);
        if (!result.resolved()) {
            for (String w : result.warnings()) {
                warnings.add("Coordinate " + fieldName + " (peer '" + safeLabel(peerRaw) + "'): " + w);
            }
        }
        return result.value();
    }

    private static boolean isValidCoordinate(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\")) {
            return false;
        }
        return COORDINATE_PATTERN.matcher(value).matches();
    }

    private static String validateVersion(String version) {
        if (version == null || version.isBlank()) {
            return "version is empty.";
        }
        if (PropertyResolver.containsPlaceholder(version)) {
            return "contains unresolved property placeholder.";
        }
        if (containsVersionRangeChar(version)) {
            return "version ranges are not supported for lookup.";
        }
        if (WHITESPACE_PATTERN.matcher(version).matches()) {
            return "version contains whitespace.";
        }
        if (version.contains("..") || version.contains("/") || version.contains("\\")) {
            return "version contains disallowed path characters.";
        }
        return null;
    }

    private static boolean containsVersionRangeChar(String value) {
        return value.indexOf('[') >= 0
                || value.indexOf(']') >= 0
                || value.indexOf('(') >= 0
                || value.indexOf(')') >= 0
                || value.indexOf(',') >= 0;
    }

    private static boolean isSpringBootManagedArtifact(String groupId, String artifactId) {
        if (SPRING_BOOT_GROUP_ID.equals(groupId)) {
            return true;
        }
        return artifactId != null && artifactId.startsWith(SPRING_BOOT_STARTER_PREFIX);
    }

    private static String normalizeScope(String rawScope) {
        if (rawScope == null) {
            return DEFAULT_SCOPE;
        }
        return rawScope.toLowerCase(Locale.ROOT);
    }

    private static boolean parseOptional(String rawOptional) {
        return rawOptional != null && "true".equalsIgnoreCase(rawOptional);
    }

    private static String safeLabel(String value) {
        return value == null ? "<missing>" : value;
    }

    private static String localName(Node node) {
        String local = node.getLocalName();
        return local != null ? local : node.getNodeName();
    }

    private static Element findFirstDirectChild(Element parent, String targetName) {
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE && targetName.equals(localName(child))) {
                return (Element) child;
            }
        }
        return null;
    }

    private static String findFirstDirectChildText(Element parent, String targetName) {
        Element child = findFirstDirectChild(parent, targetName);
        if (child == null) {
            return null;
        }
        return trimToNull(child.getTextContent());
    }

    private static List<Element> directChildElements(Element parent) {
        List<Element> children = new ArrayList<>();
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                children.add((Element) child);
            }
        }
        return children;
    }

    private static List<Element> directChildElements(Element parent, String targetName) {
        List<Element> children = new ArrayList<>();
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE && targetName.equals(localName(child))) {
                children.add((Element) child);
            }
        }
        return children;
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private record VersionResolution(String version, boolean resolved, VersionSource source) {
    }
}
