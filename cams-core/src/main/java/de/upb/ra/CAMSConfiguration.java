package de.upb.ra;

import de.upb.ra.api.frontend.CodeFrontend;
import de.upb.ra.core.srm.SrmCatalog;
import de.upb.ra.data.appConfigModel.CIAWeights;
import de.upb.ra.metrics.MultiCweCategoryRule;
import de.upb.ra.securityCriticalityAssessmentModel.ImpactScore;
import lombok.Builder;
import lombok.Data;

import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Data
@Builder
public class CAMSConfiguration {
    // Front end that gives the facts about the analysed program (language and framework specific)
    private final CodeFrontend frontend;
    private final File outputRootDirectory;
    // All SRMs of the run, in the CAMS SRM format, with their matchers
    private final SrmCatalog srmCatalog;
    private final Map<String, ImpactScore> impactScoreMap;
    private final Map<String, Double> cweWeightsMap;
    private final Set<String> weaknessCategories;
    private final Map<String, String> cweToWeaknessCategoryMap;
    private final String rootPackage;
    private final CIAWeights ciaWeights;
    private final List<String> criticalityLevels;
    // Which category an SRM with several CWEs is counted in
    private final MultiCweCategoryRule multiCweCategoryRule;
}