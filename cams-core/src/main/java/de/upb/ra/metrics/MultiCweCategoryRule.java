package de.upb.ra.metrics;

import java.util.Comparator;
import java.util.Locale;
import java.util.Map;

/**
 * Which weakness category an SRM with several CWEs is counted in. The CWE weight of such an SRM is always the
 * highest weight of its CWEs.
 */
public enum MultiCweCategoryRule {
    /**
     * Category of the first CWE of the SRM (behaviour of the TOSEM implementation, default).
     */
    FIRST,
    /**
     * Category of the CWE with the highest weight, so weight and category come from the same CWE.
     * If two CWEs have the same weight, the CWE name decides (alphabetical), so the result is always the same.
     */
    HIGHEST_WEIGHT;

    /**
     * @return the rule for a configuration value (case is ignored), FIRST for null, or null for an unknown value
     */
    public static MultiCweCategoryRule fromConfig(String value) {
        if (value == null) {
            return FIRST;
        }
        try {
            return MultiCweCategoryRule.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The weakness category of the SRM under this rule.
     */
    public String categoryOf(WiSeM srm, Map<String, String> cweToWeaknessCategoryMap) {
        if (this == FIRST) {
            return srm.getWeaknessCategoryForTheCwe(cweToWeaknessCategoryMap);
        }

        return srm.getCweSpecificScoredSrms().stream()
                .min(Comparator
                        .comparingDouble((CweSpecificScoredSrm cwe) -> -(cwe.getCweSpecificSrm().getCweWeight() * cwe.getConfidenceScore()))
                        .thenComparing(cwe -> cwe.getCweSpecificSrm().getCweName()))
                .map(cwe -> cweToWeaknessCategoryMap.get(cwe.getCweSpecificSrm().getCweName()))
                .orElse(null);
    }
}
