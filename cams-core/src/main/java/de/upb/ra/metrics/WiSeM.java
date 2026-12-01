package de.upb.ra.metrics;

import lombok.Data;
import lombok.val;

import java.util.*;

@Data
public class WiSeM {
    /**
     * True (default): WiSeM = f(SRM) x W_c(SRM) x W_t(SRM), as in the TOSEM paper.
     * False: the role weight W_t is left out (factor 1), WiSeM = f(SRM) x W_c(SRM). Used for languages whose SRMs
     * have no data flow roles, such as the Python SRMs. Set once from the configuration.
     */
    private static boolean useRoleWeights = true;

    public static void setUseRoleWeights(boolean enabled) {
        useRoleWeights = enabled;
    }

    public static boolean isUseRoleWeights() {
        return useRoleWeights;
    }

    private final String invokedMethodSignature;
    private final Set<TaintSpecificScoredSrm> taintSpecificScoredSrms;  // This provides weight of the SRM role
    private final Set<CweSpecificScoredSrm> cweSpecificScoredSrms;      // This provides weight of the CWE severity score
    private double taintSpecificAggregatedWeight;
    private double cweSpecificAggregatedWeight;

    public AggregatedSrm getTaintSpecificAggregatedWeight() {
        val res = taintSpecificScoredSrms.stream()
                .map(srm -> new AggregatedSrm(
                        srm.getTaintSpecificSrm().getSrmCategory(),
                        srm.getTaintSpecificSrm().getSrmWeight() * srm.getConfidenceScore()))
                .max(Comparator.comparingDouble(AggregatedSrm::weight))
                .orElse(new AggregatedSrm("No Category", 0.0));

        if (res.srmCategory().equalsIgnoreCase("PROPAGATOR")) {
            return new AggregatedSrm("No Category", 0.0);
        }

        return res;
    }

    /**
     * The role weight W_t of this SRM, or 1 when role weights are switched off.
     * (Named without "get" on purpose, so it is not written to the JSON output files.)
     */
    public double roleWeightFactor() {
        if (!useRoleWeights) {
            return 1.0;
        }
        return getTaintSpecificAggregatedWeight().weight();
    }

    public double getCweSpecificAggregatedWeight() {
        return cweSpecificScoredSrms.stream()
                .mapToDouble(srm -> srm.getCweSpecificSrm().getCweWeight() * srm.getConfidenceScore())
                .max()
                .orElse(0.0);
    }

    public String getWeaknessCategoryForTheCwe(Map<String, String> cweToWeaknessCategoryMap) {
        val cwe = cweSpecificScoredSrms.stream().findFirst().get().getCweSpecificSrm().getCweName();

        return cweToWeaknessCategoryMap.get(cwe);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new HashMap<>();
        map.put("methodSignature", invokedMethodSignature);
        map.put("taintSpecificAggregatedWeight", taintSpecificAggregatedWeight);
        map.put("cweSpecificAggregatedWeight", cweSpecificAggregatedWeight);
        map.put("taintSpecificScoredSrms", new ArrayList<>(taintSpecificScoredSrms));
        map.put("cweSpecificScoredSrms", new ArrayList<>(cweSpecificScoredSrms));
        return map;
    }
}
