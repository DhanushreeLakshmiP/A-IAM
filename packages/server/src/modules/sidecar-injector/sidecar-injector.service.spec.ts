import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { SidecarInjectorService, AdmissionReviewRequest } from './sidecar-injector.service';

describe('SidecarInjectorService', () => {
  let service: SidecarInjectorService;

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => defaultValue),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        SidecarInjectorService,
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<SidecarInjectorService>(SidecarInjectorService);
  });

  function buildReview(overrides?: {
    annotations?: Record<string, string>;
    labels?: Record<string, string>;
    containers?: any[];
    volumes?: any[];
  }): AdmissionReviewRequest {
    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'test-uid-123',
        kind: { group: '', version: 'v1', kind: 'Pod' },
        resource: { group: '', version: 'v1', resource: 'pods' },
        namespace: 'platform-agents',
        operation: 'CREATE',
        object: {
          metadata: {
            name: 'test-agent-pod',
            namespace: 'platform-agents',
            labels: overrides?.labels || { 'agentiam.io/inject-sidecar': 'true' },
            annotations: overrides?.annotations || { 'agentiam.io/inject-sidecar': 'true' },
          },
          spec: {
            containers: overrides?.containers || [
              { name: 'agent-app', image: 'myregistry/agent:latest' },
            ],
            volumes: overrides?.volumes,
          },
        },
      },
    };
  }

  it('should inject SPIRE sidecar into annotated pods', () => {
    const review = buildReview();
    const response = service.handleAdmissionReview(review);

    expect(response.response.uid).toBe('test-uid-123');
    expect(response.response.allowed).toBe(true);
    expect(response.response.patchType).toBe('JSONPatch');
    expect(response.response.patch).toBeDefined();

    const patch = JSON.parse(Buffer.from(response.response.patch!, 'base64').toString());
    expect(patch.length).toBeGreaterThanOrEqual(3);

    // Should add volume, volumeMount, sidecar container, and annotation
    const ops = patch.map((p: any) => p.path);
    expect(ops).toContain('/spec/volumes');
    expect(ops).toContain('/spec/containers/0/volumeMounts');
    expect(ops).toContain('/spec/containers/-');
    expect(ops).toContain('/metadata/annotations/agentiam.io~1sidecar-injected');

    // Verify sidecar container
    const sidecarOp = patch.find((p: any) => p.path === '/spec/containers/-');
    expect(sidecarOp.value.name).toBe('spire-agent');
    expect(sidecarOp.value.readinessProbe).toBeDefined();
    expect(sidecarOp.value.livenessProbe).toBeDefined();
    expect(sidecarOp.value.securityContext.runAsNonRoot).toBe(true);
  });

  it('should skip injection when annotation is not set', () => {
    const review = buildReview({ annotations: {} });
    const response = service.handleAdmissionReview(review);

    expect(response.response.uid).toBe('test-uid-123');
    expect(response.response.allowed).toBe(true);
    expect(response.response.patch).toBeUndefined();
  });

  it('should skip injection when sidecar already exists', () => {
    const review = buildReview({
      containers: [
        { name: 'agent-app', image: 'myregistry/agent:latest' },
        { name: 'spire-agent', image: 'ghcr.io/spiffe/spire-agent:1.9.6' },
      ],
    });
    const response = service.handleAdmissionReview(review);

    expect(response.response.allowed).toBe(true);
    expect(response.response.patch).toBeUndefined();
  });

  it('should append to existing volumes when present', () => {
    const review = buildReview({
      volumes: [{ name: 'config-vol', emptyDir: {} }],
    });
    const response = service.handleAdmissionReview(review);

    const patch = JSON.parse(Buffer.from(response.response.patch!, 'base64').toString());
    const volumeOp = patch.find((p: any) => p.path.startsWith('/spec/volumes'));
    expect(volumeOp.op).toBe('add');
    expect(volumeOp.path).toBe('/spec/volumes/-');
  });

  it('should append to existing volumeMounts when present', () => {
    const review = buildReview({
      containers: [
        {
          name: 'agent-app',
          image: 'myregistry/agent:latest',
          volumeMounts: [{ name: 'config', mountPath: '/etc/config' }],
        },
      ],
    });
    const response = service.handleAdmissionReview(review);

    const patch = JSON.parse(Buffer.from(response.response.patch!, 'base64').toString());
    const mountOp = patch.find((p: any) => p.path.startsWith('/spec/containers/0/volumeMounts'));
    expect(mountOp.op).toBe('add');
    expect(mountOp.path).toBe('/spec/containers/0/volumeMounts/-');
  });

  it('should set correct SPIRE agent environment variables', () => {
    const review = buildReview();
    const response = service.handleAdmissionReview(review);

    const patch = JSON.parse(Buffer.from(response.response.patch!, 'base64').toString());
    const sidecarOp = patch.find((p: any) => p.path === '/spec/containers/-');
    const envVars = sidecarOp.value.env;

    const serverAddr = envVars.find((e: any) => e.name === 'SPIRE_SERVER_ADDRESS');
    expect(serverAddr).toBeDefined();
    expect(serverAddr.value).toContain('spire-server');

    const trustDomain = envVars.find((e: any) => e.name === 'SPIRE_TRUST_DOMAIN');
    expect(trustDomain).toBeDefined();
    expect(trustDomain.value).toBe('agentiam.local');
  });

  it('should return correct AdmissionReview API version', () => {
    const review = buildReview();
    const response = service.handleAdmissionReview(review);

    expect(response.apiVersion).toBe('admission.k8s.io/v1');
    expect(response.kind).toBe('AdmissionReview');
  });
});
