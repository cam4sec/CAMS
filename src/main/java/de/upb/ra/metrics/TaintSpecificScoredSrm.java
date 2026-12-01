package de.upb.ra.metrics;

import lombok.Data;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

@Data
public class TaintSpecificScoredSrm {
    private final TaintSpecificSrm taintSpecificSrm;
    private final double confidenceScore;

    public Map<String, Object> toMap() {
        Map<String, Object> map = new HashMap<>();
        map.put("taintSpecificSrm", taintSpecificSrm);
        map.put("confidenceScore", confidenceScore);
        return map;
    }

    // equals/hashCode are written by hand on purpose. An enum's own hashCode is different in every JVM run,
    // so the generated hashCode made the order of HashSets (and of methods with equal scores) change between
    // runs. Using the role name keeps the order the same in every run.
    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof TaintSpecificScoredSrm other)) {
            return false;
        }
        return taintSpecificSrm == other.taintSpecificSrm
                && Double.compare(confidenceScore, other.confidenceScore) == 0;
    }

    @Override
    public int hashCode() {
        return Objects.hash(taintSpecificSrm == null ? null : taintSpecificSrm.name(), confidenceScore);
    }
}
