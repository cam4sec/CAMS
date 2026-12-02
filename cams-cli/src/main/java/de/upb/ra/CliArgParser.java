package de.upb.ra;

import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.api.frontend.CodeFrontend;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmLoadException;
import de.upb.ra.api.srm.SrmSourceSpec;
import de.upb.ra.core.srm.CoreMatcherFactories;
import de.upb.ra.core.srm.SrmCatalog;
import de.upb.ra.core.srm.UnsupportedSrmException;
import de.upb.ra.data.inputModel.WeaknessCategoryWeights;
import de.upb.ra.data.appConfigModel.Config;
import de.upb.ra.data.appConfigModel.ConfigLoader;
import de.upb.ra.data.appConfigModel.SrmSources;
import de.upb.ra.frontend.javaast.JavaAstCodeFrontend;
import de.upb.ra.frontend.javaast.JavaAstOptions;
import de.upb.ra.frontend.javaast.JavaLightFrontend;
import de.upb.ra.frontend.python.PythonAstFrontend;
import de.upb.ra.frontend.soot.SootCodeFrontend;
import de.upb.ra.metrics.MultiCweCategoryRule;
import de.upb.ra.securityCriticalityAssessmentModel.ImpactScore;
import de.upb.ra.srm.providers.SrmProviders;
import de.upb.ra.srm.providers.spring.SpringAnnotationSrmProvider;
import de.upb.ra.srm.providers.swan.SwanSrmProvider;
import lombok.extern.slf4j.Slf4j;
import lombok.val;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.*;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.Callable;

/**
 * Command Line Arguments parser for Picocli.
 * The main logic of the app starts from the run method.
 *
 * @author Ranjith K
 */
@Slf4j
@Command(name = "cams", mixinStandardHelpOptions = true, version = "cams 0.1",
        description = "Criticality Assessment Model for SECurity: Security Critical Indicator")
public class CliArgParser implements Callable<Integer> {
    @Option(
            names = {"-c", "--config-path"},
            description = "Configuration file path in YAML format.",
            required = true
    )
    private File configPath;

    // SRM sources in priority order (first = highest priority), already translated into the CAMS SRM format
    private final List<SrmCatalog.LoadedSource> loadedSrmSources = new ArrayList<>();

    private final Map<String, ImpactScore> impactScoreMap = new HashMap<>();

    private final Map<String, Double> cweWeightsMap = new HashMap<>();

    private final Set<String> weaknessCategories = new HashSet<>();

    private final Map<String, String> cweToCategoryMap = new HashMap<>();

    /**
     * First parses the command line arguments and then kicks off the main logic of the app.
     *
     * @return Return Code, 0 mean success.
     * @throws Exception Exception if fails to parse the command line arguments.
     */
    @Override
    public Integer call() throws Exception {
        log.info("Reading the given configuration file");
        val config = ConfigLoader.load(configPath);

        log.info("Parsing the given arguments...");
        int parseCode = parseArgs(config);

        if (parseCode != 0) {
            return parseCode;
        }

        // SRMs that are not method calls (e.g. Spring annotations) are also part of the computed metric.
        // They are the last (lowest priority) source.
        if (!config.getSecurityAssessmentConfig().getSrmSources().isIgnoreDefaultAnnotationSrms()) {
            if (!loadSrmSource(SpringAnnotationSrmProvider.defaultSource())) {
                System.exit(1);
            }
        }

        val frontendName = config.getAppConfiguration().getFrontend() == null
                ? SootCodeFrontend.NAME
                : config.getAppConfiguration().getFrontend();
        log.info("Loading the application with the code front end {}", frontendName);
        long startTime = System.nanoTime();
        val frontend = createFrontend(frontendName, config);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        log.info("Time taken (nanoseconds) for the code front end only: {}", duration);
        log.info("Time taken (milliseconds): {}", duration / 1_000_000);

        // Translate all SRMs for the computation and check that the front end can match every SRM
        SrmCatalog srmCatalog;
        try {
            srmCatalog = SrmCatalog.build(
                    this.loadedSrmSources,
                    this.cweWeightsMap,
                    frontend.getSignatureNotation(),
                    CoreMatcherFactories.forFrontend(frontend),
                    excludedSrmPrecisions(config)
            );
        } catch (UnsupportedSrmException e) {
            log.error(e.getMessage());
            return 1;
        }

        val secuMetricsConfig = CAMSConfiguration.builder()
                .frontend(frontend)
                .outputRootDirectory(new File(config.getAppConfiguration().getOutputRootDir()))
                .srmCatalog(srmCatalog)
                .impactScoreMap(Map.copyOf(this.impactScoreMap))
                .cweWeightsMap(Map.copyOf(this.cweWeightsMap))
                .weaknessCategories(this.weaknessCategories)
                .cweToWeaknessCategoryMap(this.cweToCategoryMap)
                .rootPackage(config.getAppConfiguration().getAppRootPackage())
                .ciaWeights(config.getSecurityAssessmentConfig().getCiaWeights())
                .criticalityLevels(config.getSecurityAssessmentConfig().getCriticalityLevels())
                .multiCweCategoryRule(MultiCweCategoryRule.fromConfig(config.getSecurityAssessmentConfig().getMultiCweCategory()))
                .build();

        // All SRMs used in this run (sources merged in priority order) are written to additional_info.json
        val combinedSrmMethodInfoMap = srmCatalog.getAllSrmsForReport();

        log.info("Total srm method info size: {}", combinedSrmMethodInfoMap.size());
        // AllMethodSaver.saveMethodsIntoTwoCategories(jimpleProvider, combinedSrmMethodInfoMap);

        val additionalInfo = new HashMap<Object, Object>();
        additionalInfo.put("Srms", combinedSrmMethodInfoMap);
        additionalInfo.put("totalNumberOfSrm", combinedSrmMethodInfoMap.size());
        if (!srmCatalog.getExcludedSrms().isEmpty()) {
            // only written when SRMs were left out, so runs without exclusions keep their output
            log.info("SRMs left out because of their precision: {}", srmCatalog.getExcludedSrms().size());
            additionalInfo.put("excludedSrmPrecisions", config.getSecurityAssessmentConfig().getExcludedSrmPrecisions());
            additionalInfo.put("excludedSrms", srmCatalog.getExcludedSrms());
            additionalInfo.put("totalNumberOfExcludedSrm", srmCatalog.getExcludedSrms().size());
        }
        FileUtils.writeToJsonFile(
                new File(config.getAppConfiguration().getOutputRootDir(), "additional_info.json"),
                additionalInfo
        );

        new CAMSRunner(secuMetricsConfig).run();

        long endTime_1 = System.nanoTime();
        long duration_1 = endTime_1 - startTime;
        log.info("Time taken (nanoseconds) for complete steps: {}", duration_1);
        log.info("Time taken (milliseconds): {}", duration_1 / 1_000_000);

        return 0;
    }

    /**
     * Precisions to leave out, from securityAssessmentConfig.excludedSrmPrecisions (validated by the config loader).
     */
    private static java.util.Set<de.upb.ra.api.srm.SrmPrecision> excludedSrmPrecisions(Config config) {
        val names = config.getSecurityAssessmentConfig().getExcludedSrmPrecisions();
        val result = java.util.EnumSet.noneOf(de.upb.ra.api.srm.SrmPrecision.class);
        if (names != null) {
            for (val name : names) {
                result.add(de.upb.ra.api.srm.SrmPrecision.fromName(name));
            }
        }
        return result;
    }

    /**
     * Parses the given command line arguments and validates the arguments.
     *
     * @return Returns 0 if successful otherwise 1
     */
    public int parseArgs(Config config) {
        if (config.getAppConfiguration().getAppClassPath() != null) {
            log.info("Verifying the given app class path existence.");
            val appClassFile = new File(config.getAppConfiguration().getAppClassPath());
            if (!isDirectoryExist(appClassFile, false)) {
                return 1;
            }
        }

        log.info("Verifying the given output root directory existence.");
        val outputRootDirFile = new File(config.getAppConfiguration().getOutputRootDir());
        if (!isDirectoryExist(outputRootDirFile, true)) {
            return 1;
        }

        if (config.getSecurityAssessmentConfig().getWeaknessCategoriesInfoPath().endsWith(".json")) {
            // Already generated weakness categories and its weights.
            val objectMapper = new ObjectMapper();
            try {
                // Path to your JSON file
                File file = new File(config.getSecurityAssessmentConfig().getWeaknessCategoriesInfoPath());

                // Deserialize JSON into Weakness Categories object
                List<WeaknessCategoryWeights> items = objectMapper.readValue(
                        file, new com.fasterxml.jackson.core.type.TypeReference<List<WeaknessCategoryWeights>>(){}
                );

                storeGivenWeights(items);

            } catch (IOException e) {
                log.error("Failed to read the provided Weakness Categories file " + e.getMessage());
                System.exit(1);
            }
        }


        if (config.getSecurityAssessmentConfig().getSrmSources().getCustomSources() != null) {
            addCustomSrmSources(config.getSecurityAssessmentConfig().getSrmSources());
        }

        if (!config.getSecurityAssessmentConfig().getSrmSources().isIgnoreDefaultSrms()) {
            log.info("Loading the default Srms");
            for (val defaultSource : SwanSrmProvider.defaultSources()) {
                if (!loadSrmSource(defaultSource)) {
                    log.error("Failed to load the default SRMs");
                    System.exit(1);
                }
            }
        }

        return 0;
    }

    private void addCustomSrmSources(SrmSources srmSources) {
        for (val srmSource : srmSources.getCustomSources()) {
            if (SrmProviders.forType(srmSource.getType()).isEmpty()) {
                log.warn("Unknown SRM source type {} for {}. This source is ignored.", srmSource.getType(), srmSource.getPath());
                continue;
            }

            if (!loadSrmSource(new SrmSourceSpec(srmSource.getType(), srmSource.getPath(), false, srmSource.getLanguage()))) {
                System.exit(1);
            }
        }
    }

    /**
     * Loads one SRM source with its provider and adds it as the next (lower) priority.
     *
     * @return true if the source was loaded
     */
    private boolean loadSrmSource(SrmSourceSpec source) {
        val provider = SrmProviders.forType(source.type());
        if (provider.isEmpty()) {
            log.error("No SRM provider for the type {}", source.type());
            return false;
        }

        SrmLoadContext context = this.cweWeightsMap::containsKey;
        try {
            val definitions = provider.get().load(source, context);
            val name = source.type() + (source.location() == null ? "" : ":" + source.location());
            loadedSrmSources.add(new SrmCatalog.LoadedSource(name, definitions));
            return true;
        } catch (SrmLoadException e) {
            log.error(e.getMessage());
            return false;
        }
    }

    /**
     * Creates the code front end. New front ends (other languages or frameworks) are added here.
     */
    private static CodeFrontend createFrontend(String frontendName, Config config) throws IOException {
        if (SootCodeFrontend.NAME.equalsIgnoreCase(frontendName)) {
            return SootCodeFrontend.create(new File(config.getAppConfiguration().getAppClassPath()));
        }

        if (JavaLightFrontend.NAME.equalsIgnoreCase(frontendName)) {
            // Java source code, light weight: only the sources are parsed (no library jars, no type checking)
            val app = config.getAppConfiguration();
            return JavaLightFrontend.create(JavaAstOptions.fromPatterns(
                    app.getSourcePaths(), app.getSourceExcludes(), List.of(), List.of()));
        }

        if (JavaAstCodeFrontend.NAME.equalsIgnoreCase(frontendName)) {
            // Java source code: the sources, the library jars and (optional) the annotation processors
            val app = config.getAppConfiguration();
            return JavaAstCodeFrontend.create(JavaAstOptions.fromPatterns(
                    app.getSourcePaths(), app.getSourceExcludes(), app.getClassPath(), app.getAnnotationProcessorPath()));
        }

        if (PythonAstFrontend.NAME.equalsIgnoreCase(frontendName)) {
            // appClassPath is the directory with the Python source code; the program facts are kept in the output directory
            val frontend = PythonAstFrontend.create(
                    new File(config.getAppConfiguration().getAppClassPath()),
                    new File(config.getAppConfiguration().getOutputRootDir(), "program_facts.json")
            );
            frontend.getWarnings().forEach(log::warn);
            return frontend;
        }

        log.error("Unknown code front end: {}", frontendName);
        System.exit(1);
        return null;
    }

    private void storeGivenWeights(List<WeaknessCategoryWeights> weaknessCategoriesWeights) {
        for (val categoryWeight : weaknessCategoriesWeights) {
            this.weaknessCategories.add(categoryWeight.getCategory_name());

            for (val cweWeights : categoryWeight.getCwe_weights()) {
                this.cweToCategoryMap.put(cweWeights.getCwe(), categoryWeight.getCategory_name());
                this.cweWeightsMap.put(cweWeights.getCwe(), cweWeights.getPenalized_weight());
            }

            this.impactScoreMap.put(
                    categoryWeight.getCategory_name(),
                    new ImpactScore(
                            categoryWeight.getConfidentiality_impact(),
                            categoryWeight.getIntegrity_impact(),
                            categoryWeight.getAvailability_impact()
                    )
            );
        }
    }

    /**
     * Checks the given file exists, isRegular and  the extension of the file is equals to the given extension
     *
     * @param file      File to be checked
     * @param extension Extension of the file that are expected
     * @return True if all checks pass otherwise fails
     */
    private boolean isRegularFile(File file, String extension) {
        if (!file.exists()) {
            log.error("The given file does not exist: " + file.getAbsolutePath());
            return false;
        }

        if (!Files.isRegularFile(file.toPath())) {
            log.error("The given file is not a regular file: " + file.getAbsolutePath());
            return false;
        }

        if (!file.getAbsolutePath().endsWith(extension)) {
            log.error("The given file is not a Json file: " + file.getAbsolutePath());
            return false;
        }

        return true;
    }

    /**
     * Checks the given file exists, isDirectory. If the ifNotPresentCreate is true then it creates the directory if the given path does not exist.
     *
     * @param file               File that needs to be checked
     * @param ifNotPresentCreate If this is true, it creates the directory when the given path does not exist.
     * @return True if everything pass otherwise false.
     */
    private boolean isDirectoryExist(File file, boolean ifNotPresentCreate) {
        if (!file.exists()) {
            if (!ifNotPresentCreate) {
                log.error("The given directory does not exist: " + file.getAbsolutePath());
                return false;
            }

            if (!file.mkdirs()) {
                log.error("Failed to create the directory: " + file.getAbsolutePath());
                return false;
            }
        }

        if (!file.isDirectory()) {
            log.error("The given path is not a directory: " + file.getAbsolutePath());
            return false;
        }

        return true;
    }
}
