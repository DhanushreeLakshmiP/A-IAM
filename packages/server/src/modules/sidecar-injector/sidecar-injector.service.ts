import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

/**
 * Kubernetes AdmissionReview request (v1).
 */
export interface AdmissionReviewRequest {
  apiVersion: 'admission.k8s.io/v1';
  kind: 'AdmissionReview';
  request: {
    uid: string;
    kind: { group: string; version: string; kind: string };
    resource: { group: string; version: string; resource: string };
    namespace: string;
    operation: 'CREATE' | 'UPDATE' | 'DELETE';
    object: {
      metadata: {
        name?: string;
        generateName?: string;
        namespace?: string;
        labels?: Record<string, string>;
        annotations?: Record<string, string>;
      };
      spec: {
        containers: Array<{
          name: string;
          image: string;
          volumeMounts?: Array<{ name: string; mountPath: string }>;
        }>;
        volumes?: Array<{
          name: string;
          emptyDir?: Record<string, unknown>;
          hostPath?: { path: string };
        }>;
        serviceAccountName?: string;
      };
    };
  };
}

/**
 * Kubernetes AdmissionReview response (v1).
 */
export interface AdmissionReviewResponse {
  apiVersion: 'admission.k8s.io/v1';
  kind: 'AdmissionReview';
  response: {
    uid: string;
    allowed: boolean;
    patchType?: 'JSONPatch';
    patch?: string;
  };
}

/**
 * JSON Patch operation for mutating the pod spec.
 */
interface JsonPatchOp {
  op: 'add' | 'replace' | 'remove';
  path: string;
  value?: unknown;
}

/**
 * SidecarInjectorService — Sprint 4 Task 4.5.
 *
 * Implements the MutatingAdmissionWebhook handler that injects a SPIRE
 * agent sidecar container into annotated pods. This is the application
 * code backing the Helm chart's MutatingWebhookConfiguration.
 *
 * Pods must have the label `agentiam.io/inject-sidecar: "true"` to be
 * selected by the webhook, and the annotation `agentiam.io/inject-sidecar: "true"`
 * is checked as a secondary confirmation.
 *
 * The sidecar provides the SPIFFE Workload API socket at
 * /run/spire/sockets/agent.sock for agent credential retrieval.
 */
@Injectable()
export class SidecarInjectorService {
  private readonly logger = new Logger(SidecarInjectorService.name);

  private readonly spireAgentImage: string;
  private readonly spireServerAddress: string;
  private readonly spireServerPort: number;
  private readonly trustDomain: string;
  private readonly socketPath: string;
  private readonly logLevel: string;

  constructor(private readonly configService: ConfigService) {
    this.spireAgentImage = this.configService.get<string>(
      'app.sidecarInjector.spireAgentImage',
      'ghcr.io/spiffe/spire-agent:1.9.6',
    );
    this.spireServerAddress = this.configService.get<string>(
      'app.sidecarInjector.spireServerAddress',
      'spire-server.spire-system.svc.cluster.local',
    );
    this.spireServerPort = this.configService.get<number>(
      'app.sidecarInjector.spireServerPort',
      8081,
    );
    this.trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.socketPath = this.configService.get<string>(
      'app.sidecarInjector.socketPath',
      '/run/spire/sockets/agent.sock',
    );
    this.logLevel = this.configService.get<string>(
      'app.sidecarInjector.logLevel',
      'INFO',
    );
  }

  /**
   * Handle a MutatingAdmissionWebhook request.
   *
   * Checks whether the pod has the injection annotation and, if so,
   * generates a JSON Patch to inject the SPIRE agent sidecar container
   * and shared volume.
   */
  handleAdmissionReview(review: AdmissionReviewRequest): AdmissionReviewResponse {
    const { request } = review;
    const podName = request.object.metadata.name || request.object.metadata.generateName || 'unknown';

    // Check injection annotation
    const annotations = request.object.metadata.annotations || {};
    const shouldInject = annotations['agentiam.io/inject-sidecar'] === 'true';

    if (!shouldInject) {
      this.logger.debug(`Skipping sidecar injection for pod ${podName}: annotation not set`);
      return this.allowWithoutPatch(request.uid);
    }

    // Check if sidecar is already injected (idempotent)
    const containers = request.object.spec.containers || [];
    const alreadyInjected = containers.some((c) => c.name === 'spire-agent');
    if (alreadyInjected) {
      this.logger.debug(`Skipping sidecar injection for pod ${podName}: already injected`);
      return this.allowWithoutPatch(request.uid);
    }

    // Build the JSON Patch to inject the sidecar
    const patch = this.buildInjectionPatch(request.object.spec);

    this.logger.log(
      `Injecting SPIRE agent sidecar into pod ${podName} in namespace ${request.namespace}`,
    );

    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      response: {
        uid: request.uid,
        allowed: true,
        patchType: 'JSONPatch',
        patch: Buffer.from(JSON.stringify(patch)).toString('base64'),
      },
    };
  }

  /**
   * Build JSON Patch operations to inject the SPIRE agent sidecar.
   *
   * Adds:
   * 1. A shared emptyDir volume for the SPIFFE Workload API socket
   * 2. The SPIRE agent sidecar container
   * 3. A volumeMount on the first application container for the socket
   */
  private buildInjectionPatch(podSpec: AdmissionReviewRequest['request']['object']['spec']): JsonPatchOp[] {
    const patch: JsonPatchOp[] = [];
    const socketDir = this.socketPath.substring(0, this.socketPath.lastIndexOf('/'));

    // Add the shared volume for the SPIFFE Workload API socket
    const spireVolume = {
      name: 'spire-agent-socket',
      emptyDir: {},
    };

    if (podSpec.volumes && podSpec.volumes.length > 0) {
      patch.push({
        op: 'add',
        path: '/spec/volumes/-',
        value: spireVolume,
      });
    } else {
      patch.push({
        op: 'add',
        path: '/spec/volumes',
        value: [spireVolume],
      });
    }

    // Add volumeMount to the first application container
    const appVolumeMount = {
      name: 'spire-agent-socket',
      mountPath: socketDir,
      readOnly: true,
    };

    if (podSpec.containers[0].volumeMounts && podSpec.containers[0].volumeMounts.length > 0) {
      patch.push({
        op: 'add',
        path: '/spec/containers/0/volumeMounts/-',
        value: appVolumeMount,
      });
    } else {
      patch.push({
        op: 'add',
        path: '/spec/containers/0/volumeMounts',
        value: [appVolumeMount],
      });
    }

    // Add the SPIRE agent sidecar container
    const sidecarContainer = {
      name: 'spire-agent',
      image: this.spireAgentImage,
      args: [
        '-config', '/run/spire/config/agent.conf',
        '-logLevel', this.logLevel,
      ],
      env: [
        {
          name: 'SPIRE_SERVER_ADDRESS',
          value: `${this.spireServerAddress}:${this.spireServerPort}`,
        },
        {
          name: 'SPIRE_TRUST_DOMAIN',
          value: this.trustDomain,
        },
      ],
      volumeMounts: [
        {
          name: 'spire-agent-socket',
          mountPath: socketDir,
        },
      ],
      resources: {
        requests: { cpu: '50m', memory: '64Mi' },
        limits: { cpu: '200m', memory: '128Mi' },
      },
      readinessProbe: {
        exec: {
          command: ['/opt/spire/bin/spire-agent', 'healthcheck', '-socketPath', this.socketPath],
        },
        initialDelaySeconds: 5,
        periodSeconds: 10,
      },
      livenessProbe: {
        exec: {
          command: ['/opt/spire/bin/spire-agent', 'healthcheck', '-socketPath', this.socketPath],
        },
        initialDelaySeconds: 15,
        periodSeconds: 30,
      },
      securityContext: {
        runAsNonRoot: true,
        readOnlyRootFilesystem: true,
        allowPrivilegeEscalation: false,
        capabilities: { drop: ['ALL'] },
      },
    };

    patch.push({
      op: 'add',
      path: '/spec/containers/-',
      value: sidecarContainer,
    });

    // Add annotation marking successful injection
    if (podSpec.containers[0]) {
      patch.push({
        op: 'add',
        path: '/metadata/annotations/agentiam.io~1sidecar-injected',
        value: 'true',
      });
    }

    return patch;
  }

  private allowWithoutPatch(uid: string): AdmissionReviewResponse {
    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      response: { uid, allowed: true },
    };
  }
}
