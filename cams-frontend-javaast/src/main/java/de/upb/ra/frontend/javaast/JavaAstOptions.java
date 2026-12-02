package de.upb.ra.frontend.javaast;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Input of the Java AST front end.
 *
 * @param sourceFiles             all Java source files of the application
 * @param classPath               jars and folders with the compiled libraries the application uses (not the application itself)
 * @param annotationProcessorPath jars with annotation processors (for example Lombok); empty means no annotation processing
 */
public record JavaAstOptions(List<File> sourceFiles, List<File> classPath, List<File> annotationProcessorPath) {

    /**
     * Builds the options from the paths of the configuration. Every path may be a glob pattern ({@code *}, {@code **},
     * {@code ?}, {@code {a,b}}), for example {@code ./ofbiz/*}{@code /*}{@code /src/main/java} or {@code ./lib/*.jar}.
     *
     * @param sourcePaths    folders with Java sources (searched recursively) or single Java files
     * @param sourceExcludes glob patterns of source files to leave out, relative to the source folder
     *                       (for example {@code org/example/thirdparty/**}); may be null
     * @param classPath      library jars and class folders
     * @param processorPath  annotation processor jars; may be null
     */
    public static JavaAstOptions fromPatterns(List<String> sourcePaths, List<String> sourceExcludes,
                                              List<String> classPath, List<String> processorPath) throws IOException {
        List<PathMatcher> excludes = new ArrayList<>();
        if (sourceExcludes != null) {
            for (String pattern : sourceExcludes) {
                excludes.add(FileSystems.getDefault().getPathMatcher("glob:" + pattern.replace('\\', '/')));
            }
        }
        Set<File> sources = new LinkedHashSet<>();
        for (String pattern : nonNull(sourcePaths)) {
            for (Path root : expand(pattern)) {
                if (Files.isDirectory(root)) {
                    try (Stream<Path> files = Files.walk(root)) {
                        files.filter(p -> p.toString().endsWith(".java") && Files.isRegularFile(p))
                                .sorted()
                                .filter(p -> !isExcluded(root.relativize(p), excludes))
                                .forEach(p -> sources.add(p.toFile()));
                    }
                } else if (root.toString().endsWith(".java")) {
                    sources.add(root.toFile());
                }
            }
        }
        if (sources.isEmpty()) {
            throw new IOException("The java-ast front end found no Java source files in " + sourcePaths);
        }
        return new JavaAstOptions(List.copyOf(sources), files(classPath), files(processorPath));
    }

    private static boolean isExcluded(Path relative, List<PathMatcher> excludes) {
        Path normalized = Path.of(relative.toString().replace(File.separatorChar, '/'));
        for (PathMatcher m : excludes) {
            if (m.matches(normalized)) {
                return true;
            }
        }
        return false;
    }

    private static List<File> files(List<String> patterns) throws IOException {
        Set<File> result = new LinkedHashSet<>();
        for (String pattern : nonNull(patterns)) {
            for (Path p : expand(pattern)) {
                result.add(p.toFile());
            }
        }
        return List.copyOf(result);
    }

    private static List<String> nonNull(List<String> list) {
        return list == null ? List.of() : list;
    }

    /** The existing paths that match a path or glob pattern, sorted. */
    static List<Path> expand(String pattern) throws IOException {
        String p = pattern.replace('\\', '/');
        int firstGlob = firstGlobChar(p);
        if (firstGlob < 0) {
            Path path = Path.of(p).toAbsolutePath().normalize();
            if (!Files.exists(path)) {
                throw new IOException("Path of the java-ast front end does not exist: " + pattern);
            }
            return List.of(path);
        }
        int slash = p.lastIndexOf('/', firstGlob);
        String base = slash < 0 ? "." : (slash == 0 ? "/" : p.substring(0, slash));
        String rest = slash < 0 ? p : p.substring(slash + 1);
        Path basePath = Path.of(base).toAbsolutePath().normalize();
        PathMatcher matcher = FileSystems.getDefault().getPathMatcher("glob:" + rest);
        List<Path> result = new ArrayList<>();
        // without ** the pattern has a fixed depth, so only that deep is searched
        int depth = rest.contains("**") ? Integer.MAX_VALUE : rest.split("/").length;
        if (Files.isDirectory(basePath)) {
            try (Stream<Path> paths = Files.walk(basePath, depth)) {
                paths.filter(path -> !path.equals(basePath))
                        .filter(path -> matcher.matches(Path.of(basePath.relativize(path).toString().replace(File.separatorChar, '/'))))
                        .sorted()
                        .forEach(result::add);
            }
        }
        if (result.isEmpty()) {
            throw new IOException("No path of the java-ast front end matches " + pattern);
        }
        return result;
    }

    private static int firstGlobChar(String p) {
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c == '*' || c == '?' || c == '[' || c == '{') {
                return i;
            }
        }
        return -1;
    }
}
