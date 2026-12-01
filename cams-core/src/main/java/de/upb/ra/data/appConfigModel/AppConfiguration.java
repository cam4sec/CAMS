package de.upb.ra.data.appConfigModel;

import lombok.Data;

@Data
public class AppConfiguration {
    private String appClassPath;
    private String outputRootDir;
    private String appRootPackage;
    // Optional: code front end to use (default "java-soot"). Selects the language and analysis framework.
    private String frontend;
}
