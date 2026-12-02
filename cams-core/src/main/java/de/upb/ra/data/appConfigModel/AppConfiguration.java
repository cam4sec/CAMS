package de.upb.ra.data.appConfigModel;

import lombok.Data;

import java.util.List;

@Data
public class AppConfiguration {
    private String appClassPath;
    private String outputRootDir;
    private String appRootPackage;
    // Optional: code front end to use (default "java-soot"). Selects the language and analysis framework.
    private String frontend;

    // Only for the front end "java-ast" (Java source code). Paths may be glob patterns.
    // Folders with the Java sources of the application (or single .java files)
    private List<String> sourcePaths;
    // Optional: source files to leave out, relative to a source folder (for example "org/example/thirdparty/**")
    private List<String> sourceExcludes;
    // Library jars and class folders the application uses (not the application itself)
    private List<String> classPath;
    // Optional: jars with annotation processors (for example Lombok). Without it, no annotation processing runs.
    private List<String> annotationProcessorPath;
}
