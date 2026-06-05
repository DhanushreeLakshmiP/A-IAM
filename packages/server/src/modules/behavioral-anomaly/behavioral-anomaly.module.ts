import { Module } from '@nestjs/common';
import { CibaModule } from '../ciba/ciba.module';
import { BaselineEngineService } from './baseline-engine.service';
import { DriftDetectorService } from './drift-detector.service';
import { ThreatPatternDetectorService } from './threat-pattern-detector.service';
import { AnomalyCibaEscalationService } from './anomaly-ciba-escalation.service';
import { BehavioralAnomalyService } from './behavioral-anomaly.service';
import { BehavioralAnomalyController } from './behavioral-anomaly.controller';
// Sprint 29: Forward anomaly scores to DAC Signal Aggregator
import { DacModule } from '../dac/dac.module';

/**
 * Behavioral Anomaly Detection Module — Sprint 14 (AIMS Layer 7: Observability)
 *
 * ML-based behavioral analytics for agent activity monitoring:
 * - Task 14.1: Behavioral baseline engine (normal pattern learning)
 * - Task 14.2: Drift detection (real-time anomaly scoring)
 * - Task 14.3: Threat pattern detection (specific threat signatures)
 * - Task 14.4: Anomaly dashboard (admin console data)
 * - Task 14.5: Anomaly-triggered CIBA escalation
 *
 * Sprint 29 (Task 29.3 & 29.7): After each score computation, the anomaly score
 * is published to DacSignalAggregatorService for real-time DAC decision updates.
 * The DAC DENY replaces the previous direct agent-suspend path.
 *
 * Per FR-13: "The platform SHALL apply ML-based behavioral analytics to detect
 * agents deviating from established patterns."
 */
@Module({
  imports: [CibaModule, DacModule],
  providers: [
    BaselineEngineService,
    DriftDetectorService,
    ThreatPatternDetectorService,
    AnomalyCibaEscalationService,
    BehavioralAnomalyService,
  ],
  controllers: [BehavioralAnomalyController],
  exports: [
    BehavioralAnomalyService,
    BaselineEngineService,
    DriftDetectorService,
    ThreatPatternDetectorService,
    AnomalyCibaEscalationService,
  ],
})
export class BehavioralAnomalyModule {}
