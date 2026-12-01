package de.upb.ra.core.srm;

import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.match.CallSiteMatcher;
import de.upb.ra.api.match.CallSiteMatcherFactory;
import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmPrecision;
import de.upb.ra.metrics.CweSpecificScoredSrm;
import de.upb.ra.metrics.CweSpecificSrm;
import de.upb.ra.metrics.TaintSpecificScoredSrm;
import de.upb.ra.metrics.TaintSpecificSrm;
import de.upb.ra.metrics.WiSeM;

import java.util.*;

import lombok.val;

/**
 * All SRMs of one CAMS run, built from the SRM sources in priority order (first source = highest priority).
 * <p>
 * It turns every {@link SrmDefinition} (CAMS SRM format) into the {@link WiSeM} object used by the computation,
 * and it matches call sites and annotations against the SRMs:
 * <ul>
 *     <li>A call site gets the SRM of the first source that has a matching SRM.</li>
 *     <li>Method and parameter annotation SRMs are matched by their fully qualified annotation name.
 *     If two sources define the same annotation SRM, the first source wins.</li>
 * </ul>
 * SRMs with an excluded {@link SrmPrecision} are left out completely; they are listed in {@link #getExcludedSrms()}.
 */
public final class SrmCatalog {
    /**
     * SRMs of one source as returned by its provider.
     */
    public record LoadedSource(String name, LinkedHashMap<String, SrmDefinition> definitions) {
    }

    /**
     * An SRM that is not matched against call sites (annotation or import) with the {@link WiSeM} object that is used
     * when it matches.
     */
    public record AnnotationSrm(SrmDefinition definition, WiSeM wiSeM) {
    }

    /**
     * An SRM that was left out because of its precision.
     */
    public record ExcludedSrm(String source, String id, SrmPrecision precision) {
    }

    private record Source(String name, HashMap<String, WiSeM> wiSeMs, List<CallSiteMatcher> matchers) {
    }

    private final List<Source> sources;
    private final List<AnnotationSrm> methodAnnotationSrms;
    private final List<AnnotationSrm> parameterAnnotationSrms;
    private final List<AnnotationSrm> importSrms;
    private final List<ExcludedSrm> excludedSrms;

    private SrmCatalog(List<Source> sources, List<AnnotationSrm> methodAnnotationSrms, List<AnnotationSrm> parameterAnnotationSrms,
                       List<AnnotationSrm> importSrms, List<ExcludedSrm> excludedSrms) {
        this.sources = sources;
        this.methodAnnotationSrms = methodAnnotationSrms;
        this.parameterAnnotationSrms = parameterAnnotationSrms;
        this.importSrms = importSrms;
        this.excludedSrms = excludedSrms;
    }

    /**
     * Builds the catalog with all SRMs (no precision excluded).
     */
    public static SrmCatalog build(List<LoadedSource> loadedSources,
                                   Map<String, Double> cweWeights,
                                   String frontendNotation,
                                   List<CallSiteMatcherFactory> matcherFactories) throws UnsupportedSrmException {
        return build(loadedSources, cweWeights, frontendNotation, matcherFactories, Set.of());
    }

    /**
     * Builds the catalog.
     *
     * @param loadedSources     SRM sources in priority order
     * @param cweWeights        CWE weights from the weakness categories file
     * @param frontendNotation  signature notation of the active front end
     * @param matcherFactories  call site matcher factories, tried in this order for every SRM
     * @param excludedPrecisions SRMs with one of these precisions are left out
     * @throws UnsupportedSrmException if some SRMs cannot be matched with the active front end
     */
    public static SrmCatalog build(List<LoadedSource> loadedSources,
                                   Map<String, Double> cweWeights,
                                   String frontendNotation,
                                   List<CallSiteMatcherFactory> matcherFactories,
                                   Set<SrmPrecision> excludedPrecisions) throws UnsupportedSrmException {
        val unsupported = new ArrayList<String>();
        val excluded = new ArrayList<ExcludedSrm>();
        val sources = new ArrayList<Source>();
        val methodAnnotationSrms = new LinkedHashMap<String, AnnotationSrm>();
        val parameterAnnotationSrms = new LinkedHashMap<String, AnnotationSrm>();
        val importSrms = new LinkedHashMap<String, AnnotationSrm>();

        for (val loadedSource : loadedSources) {
            val definitions = new ArrayList<SrmDefinition>();
            for (val definition : loadedSource.definitions().values()) {
                if (excludedPrecisions.contains(definition.getPrecision())) {
                    excluded.add(new ExcludedSrm(loadedSource.name(), definition.getId(), definition.getPrecision()));
                } else {
                    definitions.add(definition);
                }
            }

            // The WiSeM objects are created in the order of the definitions, so the maps and sets are built
            // exactly the same way in every run.
            val wiSeMs = new HashMap<String, WiSeM>();
            for (val definition : definitions) {
                wiSeMs.put(definition.getId(), toWiSeM(definition, cweWeights));
            }

            // Call site SRMs are grouped by the first factory that supports them.
            val definitionsPerFactory = new LinkedHashMap<CallSiteMatcherFactory, List<SrmDefinition>>();
            for (val factory : matcherFactories) {
                definitionsPerFactory.put(factory, new ArrayList<>());
            }

            for (val definition : definitions) {
                val kind = definition.getMatchKind();

                if (kind.isCallSiteKind()) {
                    val factory = matcherFactories.stream()
                            .filter(f -> f.supports(definition, frontendNotation))
                            .findFirst();
                    if (factory.isEmpty()) {
                        unsupported.add(loadedSource.name() + ": " + definition);
                        continue;
                    }
                    definitionsPerFactory.get(factory.get()).add(definition);
                } else if (kind == MatchKind.METHOD_ANNOTATION) {
                    methodAnnotationSrms.putIfAbsent(definition.getPattern(), new AnnotationSrm(definition, wiSeMs.get(definition.getId())));
                } else if (kind == MatchKind.PARAMETER_ANNOTATION) {
                    parameterAnnotationSrms.putIfAbsent(definition.getPattern(), new AnnotationSrm(definition, wiSeMs.get(definition.getId())));
                } else if (kind == MatchKind.IMPORT) {
                    importSrms.putIfAbsent(definition.getPattern(), new AnnotationSrm(definition, wiSeMs.get(definition.getId())));
                }
            }

            val matchers = new ArrayList<CallSiteMatcher>();
            for (val entry : definitionsPerFactory.entrySet()) {
                if (!entry.getValue().isEmpty()) {
                    matchers.add(entry.getKey().create(entry.getValue()));
                }
            }

            sources.add(new Source(loadedSource.name(), wiSeMs, matchers));
        }

        if (!unsupported.isEmpty()) {
            throw new UnsupportedSrmException(frontendNotation, unsupported);
        }

        return new SrmCatalog(
                List.copyOf(sources),
                List.copyOf(methodAnnotationSrms.values()),
                List.copyOf(parameterAnnotationSrms.values()),
                List.copyOf(importSrms.values()),
                List.copyOf(excluded)
        );
    }

    /**
     * Turns one SRM definition into the WiSeM object of the computation. Roles and CWEs are added in the
     * order of the definition. The CWE weight comes from the weakness categories file.
     */
    static WiSeM toWiSeM(SrmDefinition definition, Map<String, Double> cweWeights) {
        val roles = new HashSet<TaintSpecificScoredSrm>();
        for (ScoredRole role : definition.getRoles()) {
            roles.add(new TaintSpecificScoredSrm(TaintSpecificSrm.valueOf(role.role().name()), role.confidence()));
        }

        val cwes = new HashSet<CweSpecificScoredSrm>();
        for (ScoredCwe cwe : definition.getCwes()) {
            cwes.add(new CweSpecificScoredSrm(new CweSpecificSrm(cwe.cwe(), cweWeights.get(cwe.cwe())), cwe.confidence()));
        }

        return new WiSeM(definition.getId(), roles, cwes);
    }

    /**
     * @return the SRM of the first source that matches the call site, or null
     */
    public WiSeM matchCallSite(CallSite callSite) {
        for (val source : sources) {
            for (val matcher : source.matchers()) {
                val definition = matcher.match(callSite);
                if (definition != null) {
                    return source.wiSeMs().get(definition.getId());
                }
            }
        }

        return null;
    }

    public List<AnnotationSrm> getMethodAnnotationSrms() {
        return methodAnnotationSrms;
    }

    public List<AnnotationSrm> getParameterAnnotationSrms() {
        return parameterAnnotationSrms;
    }

    /**
     * SRMs left out because of their precision, in the order of the sources and of their definitions.
     */
    public List<ExcludedSrm> getExcludedSrms() {
        return excludedSrms;
    }

    /**
     * Import SRMs (matched against the imports of a method).
     */
    public List<AnnotationSrm> getImportSrms() {
        return importSrms;
    }

    /**
     * All SRMs for additional_info.json: the sources are merged in priority order, so for an id that is in more
     * than one source the last source wins (same as in earlier CAMS versions).
     */
    public HashMap<String, WiSeM> getAllSrmsForReport() {
        val combined = new HashMap<String, WiSeM>();
        for (val source : sources) {
            combined.putAll(source.wiSeMs());
        }
        return combined;
    }
}
